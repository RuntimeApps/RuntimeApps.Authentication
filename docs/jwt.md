# JWT

Bearer-token sessions. After a successful login the API returns a signed JSON Web Token (JWT). The client sends it in the `Authorization` header, and ASP.NET Core's JWT bearer authentication validates it on each request.

## Contents

- [Overview](#overview)
- [Requirements and dependencies](#requirements-and-dependencies)
- [Quick start](#quick-start)
- [Signing keys](#signing-keys)
- [What the token contains](#what-the-token-contains)
- [Session validation](#session-validation)
- [Endpoints](#endpoints)
- [Notes for frontend developers](#notes-for-frontend-developers)
- [Configuration](#configuration)
- [Account status](#account-status)
- [Extensibility](#extensibility)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

`UseJwt` does four things in one call:

1. Registers ASP.NET Core's JWT bearer scheme with your settings.
2. Adds startup validation that refuses weak or incomplete settings.
3. Registers `IJwtProvider<TUser>`, which creates the tokens, and the JWT [session issuer](authentication-sessions.md) that login uses.
4. Turns on [session validation](#session-validation), so a password change, logout of all sessions or suspended account stops working at once, and not only when the token expires.

The access token is short-lived. For sessions that last longer, add [refresh tokens](refresh-tokens.md).

## Requirements and dependencies

- [Identity integration](identity-integration.md) and a store ([Entity Framework Core](entity-framework.md) or your own).
- A signing key, kept in a secret store.
- The `Microsoft.AspNetCore.Authentication.JwtBearer` package is referenced by the library, so you do not install it separately.
- Optional: [refresh tokens](refresh-tokens.md) for long sessions.
- A JWT application cannot also register the cookie issuer for the same user type. See [Authentication sessions](authentication-sessions.md).

## Quick start

Non-secret settings in `appsettings.json`. This section binds to ASP.NET Core's `JwtBearerOptions`:

```json
{
  "Authentication": {
    "Jwt": {
      "RefreshInterval": "00:15:00",
      "TokenValidationParameters": {
        "ValidateIssuerSigningKey": true,
        "ValidateIssuer": true,
        "ValidIssuer": "https://api.example.com",
        "ValidateAudience": true,
        "ValidAudience": "https://api.example.com",
        "ValidateLifetime": true,
        "ClockSkew": "00:00:30"
      }
    }
  }
}
```

The signing key stays out of configuration files. Supply it in code from a secret:

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
    .AddEfStores<AppDbContext, IdentityUser, IdentityRole, string>()
    .AddDefaultUserMapper<IdentityUserDto>()
    .UseJwt(JwtBearerDefaults.AuthenticationScheme, builder.Configuration, options => {
        var key = builder.Configuration["Authentication:Jwt:SigningKey"]
            ?? throw new InvalidOperationException("Set Authentication:Jwt:SigningKey.");
        options.TokenValidationParameters.IssuerSigningKey =
            new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key));
    });

builder.Services.AddAuthorization();
```

`UseJwt` has two forms:

| Overload | Behavior |
| --- | --- |
| `UseJwt(scheme, IConfiguration, Action<JwtBearerOptions> configure = null)` | Binds the `Authentication:Jwt` section, then runs `configure`. |
| `UseJwt(scheme, Action<JwtBearerOptions> configure)` | Configures everything in code. |

`scheme` is the name of the authentication scheme, usually `JwtBearerDefaults.AuthenticationScheme`. Protect an endpoint as usual with `[Authorize]` or `.RequireAuthorization()`, and add `app.UseAuthentication()` and `app.UseAuthorization()` to the pipeline.

## Signing keys

`TokenValidationParameters.IssuerSigningKey` is the **active key**: it signs every new token and also validates tokens.

| Key type | Algorithm used to sign | Minimum |
| --- | --- | --- |
| `SymmetricSecurityKey` | HS256 | 256 bits (32 bytes) |
| `RsaSecurityKey` | RS256 | 2048 bits |
| `ECDsaSecurityKey`, curve P-256 / P-384 / P-521 | ES256 / ES384 / ES512 | |
| `X509SecurityKey` or `JsonWebKey` of the same families | as above | as above |

If you set `ValidAlgorithms`, the first entry the active key supports is used for signing (for example `HS512` for a symmetric key). If you do not set it, the library fills it with exactly the algorithms your keys imply, so a token signed with any other algorithm is rejected.

Use a symmetric key when the API that issues tokens is also the only API that validates them. Use an RSA or ECDSA key when other services must validate tokens without being able to issue them; give those services only the public key.

### Rotating keys

Put the new key in `IssuerSigningKey` and keep the old public or secret key in `IssuerSigningKeys` until the tokens signed with it have expired:

```cs
options.TokenValidationParameters.IssuerSigningKey = newKey;              // KeyId = "2026-12"
options.TokenValidationParameters.IssuerSigningKeys = new[] { oldKey };   // KeyId = "2026-06"
```

When `IssuerSigningKeys` is used, **every key needs a unique `KeyId`**. The token header carries the `kid` of the signing key, and validation picks the key by it. Do not mix symmetric and asymmetric keys in one scheme.

## What the token contains

The claims come from Identity's `IUserClaimsPrincipalFactory`, so they are the same as in any Identity application: the user id (`NameIdentifier`), user name, email, the user's roles and the user's claims. `ValidIssuer` and `ValidAudience` are written as `iss` and `aud`, and `exp` is the issue time plus the **access token lifetime**.

Two details are specific to this library:

- **The security stamp is never copied into the token.** A JWT payload can be read by whoever holds the token, and the stamp is key material for Identity's email and phone codes.
- **A `session_version` claim is added.** It is a one-way hash of the security stamp. It lets the API tell that the stamp changed without learning it. See the next section.

A JWT is signed, not encrypted. Do not add secrets or private data through claims.

### Access token lifetime

The lifetime of an access token is `JwtBearerOptions.RefreshInterval`. The name comes from ASP.NET Core, where the property controls metadata refresh; the library reuses it as the token lifetime so the setting binds from the same configuration section. Set it explicitly. If you do not, the value inherited from ASP.NET Core applies; at the time of writing that is `ConfigurationManager.DefaultRefreshInterval` of Microsoft.IdentityModel, 5 minutes. Relying on an inherited value ties your token lifetime to a Microsoft.IdentityModel constant, so state it in configuration. Values above one hour are allowed but logged as a warning, and zero or negative values are refused at startup.

A signed token cannot be recalled before it expires. Keep the lifetime short (5 to 15 minutes) and use [refresh tokens](refresh-tokens.md) to renew it.

## Session validation

By default every valid token is also checked on every request:

1. The `session_version` claim must be present.
2. The user must still exist, and the hash of their **current** security stamp must equal the claim.
3. The [account status policy](account-status-and-session-revocation.md) must still allow the account (purpose `SessionValidation`).

If any check fails, the request is answered with an ordinary `401` that says nothing more. This makes these events take effect immediately: password change or reset, email change, two-factor reset, `logout/all`, administrative session revocation, and an account that becomes suspended or deleted.

The price is one user lookup per authenticated request. Configure it with `AddJwtSessionValidation`:

```cs
.AddJwtSessionValidation(JwtBearerDefaults.AuthenticationScheme, options => {
    options.CacheDuration = TimeSpan.FromSeconds(30);
})
```

| Option | Default | Effect |
| --- | --- | --- |
| `Enabled` | `true` | When `false`, no claim is issued and nothing is checked. A token then stays valid until it expires, whatever happens to the account. |
| `ClaimType` | `session_version` | Name of the claim. |
| `Domain` | `runtimeapps.session-version.v1:` | A value mixed into the hash. Applications that share users can use different values so a token of one is not accepted by the other. Changing it signs everyone out of their access tokens. Every instance, and any custom `IJwtProvider`, must use the same value. It is not a secret. |
| `CacheDuration` | `00:00:00` | How long a successful check is remembered in memory, per user and session version. A positive value saves the lookup but delays every revocation and suspension by up to that long, and each server instance has its own cache. |

`UseJwt` already enables validation with these defaults. Call `AddJwtSessionValidation` only to change them, or for a scheme you registered without `UseJwt`.

**Tokens without the claim are rejected** while validation is on. If you switch from another token provider, or from an older version of the library, users must sign in again.

## Endpoints

This feature adds no routes of its own. The token is returned by the login endpoints (`POST /login`, `POST /login/external`, `POST /login/two-factor`) and by `POST /refresh`. See [Authentication sessions](authentication-sessions.md#endpoints).

## Notes for frontend developers

The token appears in `meta` of the login response and in the body of the refresh response:

```json
{
  "authenticationToken": "eyJhbGciOi...",
  "expireDate": "2026-12-10T10:15:00+00:00",
  "refreshToken": "...",
  "refreshTokenExpireDate": "2026-01-09T10:00:00+00:00",
  "sessionId": "0f8e..."
}
```

`refreshToken`, `refreshTokenExpireDate` and `sessionId` appear only when [refresh tokens](refresh-tokens.md) are enabled.

- Send the token as `Authorization: Bearer <authenticationToken>` on every API call.
- `expireDate` is when the access token stops working. Refresh a little before it, not after.
- A `401` can mean the token expired, or the session was ended on the server (password change, logout of all sessions, a blocked account). Try `POST /refresh` once. If that also answers `401`, send the user to sign in.
- The token is readable by anyone who has it. You can decode it to show the user's name, but do not trust it for anything the server must decide, and do not rely on claims inside it being current: roles and claims are copied when the token is issued. A role or claim change made through the library's user endpoints invalidates the user's access tokens, so the old token is rejected and a refresh returns current claims. Changes made some other way are not seen until the token is renewed.
- Where to keep tokens: an in-memory variable is safest against script injection but is lost on reload. Local storage survives reload but any script on the page can read it. If you need persistence in a browser, consider the [cookie](cookie-sessions.md) mode instead.

## Configuration

Section `Authentication:Jwt` binds to `JwtBearerOptions` (when you use the `IConfiguration` overload). The settings that matter:

| Setting | Required | Effect |
| --- | --- | --- |
| `TokenValidationParameters.IssuerSigningKey` | Yes | The active signing key. Set in code. |
| `TokenValidationParameters.IssuerSigningKeys` | No | Additional keys that only validate. Used for rotation. |
| `TokenValidationParameters.ValidIssuer` | Yes | Written as `iss` and checked on every request. |
| `TokenValidationParameters.ValidAudience` | Yes | Written as `aud` and checked on every request. |
| `TokenValidationParameters.ValidAlgorithms` | No | Accepted algorithms. Filled from your keys when empty. |
| `TokenValidationParameters.ClockSkew` | No | Tolerance for clock differences. Allowed range 0 to 5 minutes. |
| `RefreshInterval` | Set it | The access token lifetime. Must be greater than zero. |

The application **refuses to start**, listing every problem at once, if any of these is true:

- `IssuerSigningKey` is missing, or a key is of an unsupported type, a symmetric key shorter than 256 bits or an RSA key shorter than 2048 bits.
- Symmetric and asymmetric keys are mixed.
- `ValidAlgorithms` contains `none`, an algorithm no configured key can verify, or no algorithm the active key supports.
- `ValidateIssuerSigningKey`, `ValidateIssuer`, `ValidateAudience`, `ValidateLifetime`, `RequireSignedTokens` or `RequireExpirationTime` is `false`. Turning off token validation is not supported, in any environment.
- `ValidIssuer` or `ValidAudience` is empty.
- `ClockSkew` is negative or above five minutes.
- `IssuerSigningKeys` is used and a key has no `KeyId`, or two keys share one.
- `RefreshInterval` is zero or negative.

Settings for [session validation](#session-validation) are separate (`AddJwtSessionValidation`).

## Account status

Session validation asks the [account status policy](account-status-and-session-revocation.md) on every request, with the purpose `SessionValidation`. A suspended or deleted account therefore loses its tokens at once, unless you set `CacheDuration`, which delays it by that long. [Refresh](refresh-tokens.md) is checked as well, so a blocked account cannot get a new token.

## Extensibility

| Interface | What it does |
| --- | --- |
| `IJwtProvider<TUser>` | Creates the access token: `GenerateTokenAsync(user, ct)` returns a `Token` with `AuthenticationToken` and `ExpireDate`. The default is `JwtProvider<TUser, TKey>`. Register your own before `UseJwt` to change the claims or the format. |
| `IAuthenticationSessionIssuer<TUser>` | The JWT implementation calls `IJwtProvider` and, when refresh tokens are on, creates the refresh session. |
| `IUserClaimsPrincipalFactory<TUser>` | Identity's own seam for choosing which claims go into the token. Often the simplest way to add a claim. |

A custom `IJwtProvider` must write the `session_version` claim with the same `ClaimType` and `Domain`, or turn off session validation. The default `JwtProvider` has a public constructor for this reason. To add a claim, a custom claims principal factory is usually enough and keeps the rest of the behavior:

```cs
public class AppClaimsFactory : UserClaimsPrincipalFactory<AppUser, AppRole> {
    public AppClaimsFactory(UserManager<AppUser> users, RoleManager<AppRole> roles, IOptions<IdentityOptions> options)
        : base(users, roles, options) { }

    protected override async Task<ClaimsIdentity> GenerateClaimsAsync(AppUser user) {
        var identity = await base.GenerateClaimsAsync(user);
        identity.AddClaim(new Claim("tenant", user.TenantId));
        return identity;
    }
}

builder.Services.AddScoped<IUserClaimsPrincipalFactory<AppUser>, AppClaimsFactory>();   // before AddRuntimeAppsAuthentication
```

## Security notes

- **Protect the signing key.** Anyone who holds it can mint a token for any user. Store it in a secret manager or key vault, never in source control, and rotate it if it leaks.
- **Prefer asymmetric keys** when other services only need to verify tokens.
- **Use short lifetimes.** Session validation covers revocation, but a short lifetime limits damage if a token is stolen from a client.
- **Do not disable session validation** unless you accept that a stolen token works until it expires and that a password change does not end existing sessions.
- **Run multiple instances with the same key and `Domain`,** and remember that `CacheDuration` is per instance.
- **Issuer and audience** are required so a token for one application is not accepted by another.
- **HTTPS only.** A bearer token is a password for its lifetime.

## Related

- Sample: [basic sample](../Samples/RuntimeApps.Authentication.Sample/).
- Previous: [Authentication sessions](authentication-sessions.md). Alternative: [Cookie sessions](cookie-sessions.md). Next: [Refresh tokens](refresh-tokens.md).
- [Account status and session revocation](account-status-and-session-revocation.md) · [Security](security.md) · [API conventions](api-conventions.md)
