# RuntimeApps.Authentication

The UserManager of ASP.Net core is good for most of the porposes and it implements in various types of [Databases](https://github.com/dotnet/aspnetcore/tree/main/src/Identity#community-maintained-store-providers).

But there are some problems with this implementation. I list some of them that I have tried to improve it:

- The Identity server of ASP.Net core has used [Identity Server 4](https://github.com/IdentityServer/IdentityServer4) however it has been archived and moved to [Duende Software](https://github.com/duendesoftware) which is not free. But I believe in most cases software doesn't need an Identity Server and They want to have simple user management. So this repository only supports simple usage of user managers based on what might be useful for your project.
- The default implementation of ASP.Net core user manager has been dependent on MVC (implements razor pages). This repository focuses on Web API applications that have separate frontend and backend code. So you can easily use APIs on user managers and external logins.
- Some implementations of ASP.Net core user management should be improved. For example, `UserManager<TUser>` doesn't inherit any interfaces which makes it very hard to write tests. In this repository, I have tried to solve some of these problems.
- Asp.Net core external social logins works based on redirecting to the social login page which is not useful in ASP.Net core Web APIs. ASP.Net core implements this by using MVC and managing the request responses, But this repository has implemented social login token validation which is useful for APIs that don't access user pages (Mobile apps and frontend frameworks).

## Samples
There is lots of samples that show how to use ASP.Net core identity and this library. Duo to the fact that this library is using ASP.Net core identity, other samples of other projects is useful too. The samples that re provided are:

Sample | Description
--- | ----
[Basic](./Samples/RuntimeApps.Authentication.Sample/) | Basic sample that configure simple user manager with basic APIs and external logins.
[Custom Model](./Samples/RuntimeApps.Authentication.Sample.CustomModel/) | Sample with custom user and role model which gets data from user and external login.
[Custom Validation](./Samples/RuntimeApps.Authentication.Sample.CustomValidation/) | Sample of ASP.Net core identity which costomize validation.
[Custom Store](./Samples/RuntimeApps.Authentication.Sample.CustomStore/) | Sample of implementing identity stores
[Role Authorize](./Samples/RuntimeApps.Authentication.Sample.RoleAuthorize/) | Sample of user role management and authroization based on role-base authorization.
[Claim Authorize](./Samples/RuntimeApps.Authentication.Sample.ClaimAuthorize/) | Sample of managing roles and claims of user. Also, implementing a sample of claim-based authorization in ASP.Net core
[Cookie Authentication](./Samples/RuntimeApps.Authentication.Sample.CookieAuthentication/) | Sample of use cookie authentication for handling authentication and authorization.
[Custom claim](./Samples/RuntimeApps.Authentication.Sample.CustomClaim/) | Sample of add custom claim to jwt token and describe default implementation of claim factory.
Email Verification | Verify user email by sending an email to user for validation
[Email verification](./Samples/RuntimeApps.Authentication.Sample.EmailVerification/) | Registration, forgot password, verified email change (user and administrator, with a notifier for the previous address) and email second-factor codes, all sent through MailKit.
[Authentication events](./Samples/RuntimeApps.Authentication.Sample/) | The basic sample registers a sink that writes every authentication event as a structured log entry.
[Two-factor authentication](./Samples/RuntimeApps.Authentication.Sample.TwoFactor/) | Authenticator app and email codes as a second login step, with the administrator reset.
Protect personal data | Protect personal user data in database by encrypt user data

## Getting Started

### Request body contracts

Role assignment routes accept a named request object such as `{ "roles": ["Admin"] }` rather than a bare string array. Bulk user-claim routes accept `{ "claims": [{ "type": "department", "value": "finance" }] }`. Role create and update routes accept `{ "role": { ... } }`; the nested role payload uses the consumer's configured role type so custom role fields remain available. These request shapes are versioned API changes for clients of those routes. Single-claim requests continue to use the named `ClaimDto` body, and the authentication, registration, verification, and password routes use named request DTOs.

An external login whose email claim is not trusted is never matched to an existing account by email: the claim is ignored, and a new account is created without that email. Identity operations do not expose cancellation overloads; endpoint handlers check request cancellation before starting them and finish in-flight writes. See [External login policy](#external-login-policy) for account resolution, linking, unlinking, and the limits of the non-transactional design.

`IUserManager<TUser>` provides user lookup, create, update, delete, and principal lookup operations. For services that need specific capabilities, inject focused contracts such as `IUserPasswordManager<TUser>`, `IUserEmailManager<TUser>`, `IUserRoleManager<TUser>`, or `IUserClaimManager<TUser>`. `AddRuntimeAppsAuthentication<TUser, TRole, TKey>()` registers these contracts to the same scoped `RuntimeAppsUserManager<TUser>` instance. The concrete manager remains customizable: derive from `RuntimeAppsUserManager<TUser>` and register it with `.AddUserManager<YourUserManager>()` after calling `AddRuntimeAppsAuthentication`. A manager registered directly as `UserManager<TUser>` before the builder must also derive from `RuntimeAppsUserManager<TUser>` to share the focused interfaces.

To use this library do the steps:

### Install packages:

Install `RuntimeApps.Authentication` package which implements base services.

```Install-Package RuntimeApps.Authentication```

If you want to use EntityFrameworkCore implementation of Authentication install the package

```Install-Package RuntimeApps.Authentication.EF```

Or you can install other implementations of the store [link](https://github.com/dotnet/aspnetcore/tree/main/src/Identity#community-maintained-store-providers)

### Create needed classes

Create your own `ApplicationDbContext` and inherent `IdentityDbContext`

### Configure Services

Add required services to DI:

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
    .AddEfStores<ApplicationDbContext, IdentityUser, IdentityRole, string>()
    .UseJwt(JwtBearerDefaults.AuthenticationScheme, builder.Configuration, option => {
        var signingKey = builder.Configuration["Authentication:Jwt:SigningKey"]
            ?? throw new InvalidOperationException("Set Authentication:Jwt:SigningKey in user secrets or an environment variable.");
        option.TokenValidationParameters.IssuerSigningKey =
            new SymmetricSecurityKey(Encoding.UTF8.GetBytes(signingKey));
        option.SaveToken = true; // Overrides Authentication:Jwt:SaveToken.
    })
    .AddValidators();
```

The JWT settings are checked at startup; see [JWT signing keys and validation](#jwt-signing-keys-and-validation) for the required settings, key storage and key rotation.

Configure AutoMapper:

```cs
builder.Services.AddAutoMapper(conf => {
    conf.AddProfile<IdentityUserMapper<IdentityUser, IdentityUserDto, string>>();
});
```

Add endpoints (There are more endpoints in samples):

```cs
app.MapGroup("api")
    .WithTags("Authentication APIs")
    .MapAuthenticationApi<IdentityUser, IdentityUserDto, string>()
    .MapRegistrationApi<IdentityUser, IdentityUserDto, string>();

app.MapGroup("api")
    .MapVerificationApi<IdentityUser, IdentityUserDto, string>();

app.MapGroup("api/account")
    .WithTags("Account APIs")
    .MapAccountManagementApi<IdentityUser, IdentityUserDto, string>();
```

You can add more services and customize services. Also, there are some [samples](./Samples/) in this repository.

## JWT signing keys and validation

`UseJwt` issues access tokens and validates them with ASP.NET Core's JwtBearer handler, both from the same `JwtBearerOptions` of the scheme. There is no separate options type: keys, algorithms and validation switches are `TokenValidationParameters`, and `RefreshInterval` is the lifetime of issued access tokens. The library checks these settings when the application starts and refuses weak or incomplete ones, in every environment. There is no switch to turn the checks off.

### Minimal configuration

Everything except the key can live in `appsettings.json`:

```json
{
  "Authentication": {
    "Jwt": {
      "RefreshInterval": "00:15:00",
      "TokenValidationParameters": {
        "ValidIssuer": "https://api.example.com",
        "ValidAudience": "https://api.example.com",
        "ValidateIssuerSigningKey": true,
        "ValidateIssuer": true,
        "ValidateAudience": true,
        "ValidateLifetime": true,
        "ClockSkew": "00:00:30"
      }
    }
  }
}
```

The key cannot be bound from JSON. Set it in code from a secret store:

```cs
.UseJwt(JwtBearerDefaults.AuthenticationScheme, builder.Configuration, option => {
    var signingKey = builder.Configuration["Authentication:Jwt:SigningKey"]
        ?? throw new InvalidOperationException("Set Authentication:Jwt:SigningKey in user secrets or an environment variable.");
    option.TokenValidationParameters.IssuerSigningKey =
        new SymmetricSecurityKey(Encoding.UTF8.GetBytes(signingKey)) { KeyId = "2026-12" };
})
```

Microsoft's `TokenValidationParameters` leaves `ValidateIssuerSigningKey` off by default, so it must be set to `true` explicitly.

### What is checked at startup

| Setting | Rule |
| --- | --- |
| `IssuerSigningKey` | Must be set. It is the active key that signs new tokens. |
| Key type and size | Symmetric keys need at least 256 bits (32 bytes), RSA keys at least 2048 bits, ECDSA keys must use P-256, P-384 or P-521. X509 and JSON web keys follow the same rules. |
| `IssuerSigningKey` and `IssuerSigningKeys` | Symmetric and asymmetric keys must not be mixed. |
| `ValidAlgorithms` | Left empty, it is filled with exactly the algorithms your keys imply. If you list algorithms, `none` is refused, every entry must be verifiable by at least one of your keys, and one entry must fit the active key. |
| `ValidateIssuerSigningKey`, `ValidateIssuer`, `ValidateAudience`, `ValidateLifetime`, `RequireSignedTokens`, `RequireExpirationTime` | Must all be `true`. |
| `ValidIssuer`, `ValidAudience` | Must be set. They are written into issued tokens and checked on every request. |
| `ClockSkew` | Between zero and 5 minutes. |
| `RefreshInterval` | Must be greater than zero. Above 1 hour it only logs a warning (see [Access-token lifetime](#access-token-lifetime)). |
| `KeyId` | When `IssuerSigningKeys` is used, every key needs a `KeyId` and the ids must be unique. |

All problems are reported together in one `OptionsValidationException`. The checks apply only to the scheme you pass to `UseJwt`; other JwtBearer schemes in the same application are left alone.

### Signing algorithm and key types

The active key decides the signing algorithm:

| Active key | Signs with |
| --- | --- |
| Symmetric | HS256 |
| RSA | RS256 |
| ECDSA P-256 / P-384 / P-521 | ES256 / ES384 / ES512 |

To sign with another algorithm that your key supports, such as HS512 or PS256, list it first in `ValidAlgorithms` (`"ValidAlgorithms": ["HS512"]`). The first listed algorithm that fits the active key is used. A token signed with any algorithm that is not allowed is rejected, so an unsigned token (`alg: none`) or a token that tries to reuse an RSA public key as an HMAC secret never validates.

When the key has a `KeyId`, issued tokens carry it as the `kid` header. Tokens never contain the Identity security stamp: it is key material for Identity's email and phone codes, and the payload of a JWT can be read by anyone who holds the token.

Several services that validate the same tokens should use an asymmetric key, so they only need the public key. A service that only validates tokens issued elsewhere does not need `UseJwt`; register the public key with `AddJwtBearer`. The library does not publish a JWKS endpoint, so distribute public keys yourself.

### Keeping keys out of source control

Never commit a signing key or put one in `appsettings.json`. Read it through configuration from user secrets (Development), an environment variable such as `Authentication__Jwt__SigningKey`, or a secret store such as Azure Key Vault or AWS Secrets Manager. The samples read the key from user secrets for this reason and stop with a clear message when it is missing. A key that was ever committed stays in the repository history, so treat it as public and replace it.

An RSA key from a PEM secret:

```cs
var rsa = RSA.Create();
rsa.ImportFromPem(builder.Configuration["Authentication:Jwt:PrivateKeyPem"]);
option.TokenValidationParameters.IssuerSigningKey = new RsaSecurityKey(rsa) { KeyId = "2026-12" };
```

### Rotating keys

`IssuerSigningKey` signs new tokens. Keys in `IssuerSigningKeys` are only trusted for validation. Rotation moves a key from one role to the other, with an overlap so tokens that are still alive keep working. Every key needs a `KeyId`.

```cs
// Phase 1: both keys are trusted, the old key still signs.
option.TokenValidationParameters.IssuerSigningKey = oldKey;
option.TokenValidationParameters.IssuerSigningKeys = new SecurityKey[] { newKey };

// Phase 2: the new key signs, the old key is still trusted.
option.TokenValidationParameters.IssuerSigningKey = newKey;
option.TokenValidationParameters.IssuerSigningKeys = new SecurityKey[] { oldKey };

// Phase 3: the old key is retired.
option.TokenValidationParameters.IssuerSigningKey = newKey;
```

1. **Phase 1** gives every instance, and every other service that validates the tokens, the new key before anything is signed with it. A token signed with a key that an instance does not know is rejected there. With a single instance you can skip this phase.
2. **Phase 2** switches signing to the new key.
3. **Phase 3** runs after the longest-lived token signed with the old key has expired: wait at least `RefreshInterval` plus `ClockSkew` after phase 2.

Tokens issued before key ids existed have no `kid` header and are checked against every configured key, so adding a `KeyId` to your existing key does not invalidate them.

Keys set in code are read when the application starts, so a rotation takes effect on restart. The library does not watch for key changes.

If a key is compromised, remove it immediately instead of waiting. Every token signed with it stops working at once. Clients that hold a refresh token get a new access token from `/refresh`, signed with the current key; other clients must sign in again.

### Access-token lifetime

`UseJwt` uses `RefreshInterval` as the lifetime of issued access tokens. The library does not enforce a maximum, but a value above 1 hour logs a warning at startup, because a stateless access token cannot be revoked before it expires unless [session validation](#access-jwts) is on (see [Refresh Token Management](#refresh-token-management)). Prefer a short lifetime of a few minutes together with refresh tokens. A token is still accepted for `ClockSkew` after its expiry.

### Upgrade notes

- Applications that start with an incomplete or weak JWT configuration now fail at startup. The usual causes are `ValidateIssuerSigningKey` left at its default `false`, `ValidateIssuer = false`, a missing `ValidIssuer` or `ValidAudience`, and a signing key under 256 bits. The exception lists every problem.
- Accepted algorithms are now limited to those your keys imply, unless you list them in `ValidAlgorithms`. Applications that already use an HMAC key keep signing with HS256 and see no difference.
- Asymmetric keys (RSA and ECDSA) can now be used for signing. Earlier versions always signed with HMAC.
- Tokens no longer contain the Identity security-stamp claim. Code that read it from the JWT must stop; it was never meant to be exposed.
- Tokens carry a `kid` header when the signing key has a `KeyId`.
- Tokens now carry a hashed `session_version` claim and are checked against the user's security stamp on every request; see [Account status, sessions and revocation](#account-status-sessions-and-revocation).
- `JwtProvider<TUser, TKey>` has the constructor `(JwtBearerOptions, IUserClaimsPrincipalFactory<TUser>, IdentityOptions = null)`, plus one that also takes the session version claim type. The optional `IdentityOptions` tells it which claim is the security stamp; Identity's default claim type is used when it is omitted. The overload that took `IOptions<JwtBearerOptions>` is gone, so code that built the provider by hand must pass `options.Value`. Applications that register it through `UseJwt` are not affected.
- Replace any signing key that earlier versions of the samples, or your own code, committed to source control.

## External Social Logins

### Explicit feature registration and configuration

`AddRuntimeAppsAuthentication<TUser, TRole, TKey>()` registers core Identity managers, the account service, and default user mappers only. Stores and optional features are registered explicitly. The existing `UseJwt`, `AddVerificationServices`, `AddForgotPassword`, `AddRefreshToken`, and provider methods remain available as fluent APIs.

Option sections are `Authentication:Jwt` (the existing `JwtBearerOptions` type), `Authentication:Verification`, `Authentication:ForgotPassword`, `Authentication:RefreshTokens`, and `Authentication:ExternalLogin:Google|Facebook|Microsoft`. Each feature supports configuration binding followed by an action callback. The callback runs after binding, so explicitly assigned values win while untouched values remain from configuration:

```cs
.AddVerificationServices(builder.Configuration)
.AddVerificationServices(options => options.CodeLength = 8)
.AddForgotPassword(builder.Configuration)
.AddRefreshToken(builder.Configuration, options => options.TokenLifetime = TimeSpan.FromDays(14))
.UseJwt(JwtBearerDefaults.AuthenticationScheme, builder.Configuration, options => options.RequireHttpsMetadata = true)
```

The JWT overload binds `Authentication:Jwt` to the selected scheme only. For example, appsettings can hold `SaveToken`, `RefreshInterval`, and `TokenValidationParameters` (such as issuer and audience settings), while the callback can set an unbindable `IssuerSigningKey` from user secrets or an environment variable. Keep the signing key out of committed JSON. The callback overrides only the properties it assigns.

Actions alone remain supported. Defaults are supplied by each options type; configuration binding runs before callbacks; standard Options post-configuration runs afterward; feature validation runs on application startup. External provider options bind JSON values while callbacks can set non-bindable mapper delegates. Keep credentials in user secrets, environment variables, or a secret manager.

Session issuance is selected explicitly. `.UseJwt(...)` registers the JWT session issuer along with the JWT provider. For cookie applications, add `.AddCookieSession(options => options.IsPersistent = true)`, which registers a hardened cookie scheme and the issuer in one call (see [Cookie sessions, CSRF and CORS](#cookie-sessions-csrf-and-cors)); applications that configure the cookie scheme themselves add `.AddCookieAuthenticationSessionIssuer(...)` instead. Persistence defaults to `false`. Do not register both issuers for one user type. Refresh and logout endpoints use the mode reported by this same issuer registration, independent of the default sign-in scheme. Refresh tokens remain opt-in through `.AddRefreshToken(...)`: JWT clients receive refresh token data in the response, while cookie clients receive an HttpOnly refresh-token cookie.

Account operations, JWT creation, refresh-token operations, and external HTTP validation accept cancellation tokens where their dependencies support them. ASP.NET Core Identity user-store and sign-in APIs used for account lookup and credential checks do not expose cancellation-token overloads, so cancellation cannot interrupt those calls once started.

Applications upgrading from earlier releases should add exactly one issuer registration. JWT applications using `.UseJwt(...)` receive the JWT issuer automatically. Cookie applications should add `.AddCookieSession(...)`, or `.AddCookieAuthenticationSessionIssuer(...)` and ensure its configured scheme matches the cookie scheme registered with ASP.NET Core.

Applications implementing `IUserAccountService<TUser>`, `IJwtProvider<TUser>`, or `IExternalLoginProvider<TUser>` directly should add the new optional cancellation-token parameter(s). Applications supplying a custom `IAuthenticationSessionIssuer<TUser>` must also set its `Mode` to `Jwt` or `Cookie` for refresh/logout endpoints. Existing call sites can omit cancellation tokens; ASP.NET Core Identity calls that do not accept tokens remain non-cancellable once started.

Registrations use `TryAdd` to preserve application-provided services. Store interfaces for a single store implementation resolve the same scoped store instance. Use `AddUserMapper` to replace the selected mapper; register custom store interfaces before `AddStores` to retain your implementations. Repeating feature registration appends options configuration in call order and does not duplicate default provider/service registrations.

In many cases you want to add social login to your project, so users can quickly log in and use the application. External login needs to redirect the user to the social login pages which are not useful for API services. This repository provides an easy way to handle external login in ASP.Net core web API. You only should do:

In the frontend part, you could use various libraries based on what framework you are using. For example, you could use [Angular Social Login](https://www.npmjs.com/package/@abacritt/angularx-social-login) in angular and [react-social-login
](https://www.npmjs.com/package/react-social-login) in react. These packages get a token from the client, The only thing that frontend should do is send the token to API and get the application usage token. The implemented API validates and generates needed data.

In the backend, we provide some external login validators. each validator has a configuration that needs to be added to DI.

- **Google Authentication:** For adding google authentication to your API you need to create the Google OAuth 2.0 Client ID and secret [[link](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/social/google-logins?view=aspnetcore-6.0#create-the-google-oauth-20-client-id-and-secret)] and store them in configuration [[link](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/social/google-logins?view=aspnetcore-6.0#store-the-google-client-id-and-secret)]. Finally you should add the configuration and service to DI by using these code:

```cs
.AddGoogleExternalLogin(option => {
        option.ClientId = builder.Configuration["Authentication:Google:ClientId"];
        option.ClientSecret = builder.Configuration["Authentication:Google:ClientSecret"];
        option.Mapper = (data)=> GoogleExternalLoginOption<IdentityUser<int>>.UserIdentityMapper<IdentityUser<int>, int>(data);
    })
```

- **Facebook Authentication:** For adding Facebook authentication to your API you need to create the app in Facebook [[link](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/social/facebook-logins?view=aspnetcore-6.0#create-the-app-in-facebook)] and store them in configuration [[link](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/social/facebook-logins?view=aspnetcore-6.0#store-the-facebook-app-id-and-secret)]. Finally you should add the configuration and service to DI by using these code:

```cs
.AddFacebookExternalLogin(option => {
        option.ClientId = builder.Configuration["Authentication:Facebook:AppId"];
        option.ClientSecret = builder.Configuration["Authentication:Facebook:AppSecret"];
        option.Mapper = (data) => FacebookExternalLoginOption<IdentityUser<int>>.UserIdentityMapper<IdentityUser<int>, int>(data);
        // Facebook emails are trusted by default; set Never to stop relying on them.
        // option.EmailTrust = ExternalLoginEmailTrustMode.Never;
    })
```

- **Microsoft Authentication:** For adding Microsoft authentication to your API you need to create the app in Microsoft developer portal [[link](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/social/microsoft-logins?view=aspnetcore-6.0#create-the-app-in-microsoft-developer-portal)] and store them in configuration [[link](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/social/microsoft-logins?view=aspnetcore-6.0#store-the-microsoft-client-id-and-secret)]. Finally you should add the configuration and service to DI by using these code:

```cs
.AddMicrosoftExternalLogin(option => {
        option.ClientId = builder.Configuration["Authentication:Microsoft:ClientId"];
        option.ClientSecret = builder.Configuration["Authentication:Microsoft:ClientSecret"];
        option.Mapper = (data) => MicrosoftExternalLoginOption<IdentityUser<int>>.UserIdentityMapper<IdentityUser<int>, int>(data);
        // Microsoft emails are not trusted by default. Read "Email trust" before enabling Always.
        // option.EmailTrust = ExternalLoginEmailTrustMode.Always;
    })
```

- **Custome Authentication**: If you want to add other external login to your application you should implement [`IExternalLoginProvider`](RuntimeApps.Authentication/Interface/IExternalLoginProvider.cs) for your external login. Then add it to DI

```cs
builder.Services.AddTransient<IExternalLoginProvider, CustomeExternalLoginProvider>();
```

## Rate limiting and brute-force protection

Throttling the public endpoints is **optional**. The library does not turn it on for you, and no feature registration (`AddRefreshToken`, `AddTwoFactor`, ...) adds a limiter. Pick one:

```csharp
// 1. The library's own limiter: counts per client address and per account, in process memory.
builder.Services.AddAuthentication().AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddAuthenticationRateLimiter(builder.Configuration, options => {
        options.Policies[AuthenticationRateLimitPolicies.Login].SubjectClientPermitLimit = 3;
    });

// 2. ASP.NET Core's rate limiter: the endpoints are tagged with the policy names below and you define the policies.
//    Middleware runs before the body is read, so these policies cannot limit per user name or account.
    .UseAspNetCoreRateLimiting();
builder.Services.AddRateLimiter(options => options.AddFixedWindowLimiter(AuthenticationRateLimitPolicies.Login, ...));
app.UseRateLimiter();
```

Both can be combined. With neither, the library does not throttle and your gateway has to. A rejected request gets **429 Too Many Requests** with a `Retry-After` header and a problem body with code `too_many_requests`; it never says whether the account exists. Rejected requests do no work: no password check, lookup, email or token operation.

### How the built-in limiter counts

Each policy has up to three fixed-window limits, checked in this order and stopping at the first rejection:

| Limit | Counts | Why |
| --- | --- | --- |
| `ClientPermitLimit` | requests from one client address | slows one source, whatever it targets |
| `SubjectClientPermitLimit` | one account (or handle) from one client address | stops guessing against one account from one source |
| `SubjectPermitLimit` | one account (or handle) from all addresses | a ceiling for guessing spread across many addresses |

A limit of `0` turns that dimension off. IPv6 clients are grouped by /64. The account or handle is trimmed, upper-cased, capped at 256 characters and stored only as a hash. Options bind from `Authentication:RateLimiting:Policies:<policy>` (`Window` defaults to one minute, limits go up to 100000) and are validated at startup.

### Endpoints and policies

| Endpoint | Policy | Defaults per minute (client / account+client / account) | Subject |
| --- | --- | --- | --- |
| `POST login` | `auth-login` | 30 / 5 / 20 | user name |
| `POST login/external` | `auth-external-login` | 20 / - / - | none |
| `POST register` | `auth-register` | 5 / - / - | none |
| `POST register/verify` | `auth-register-verify` | 20 / - / - | verification handle |
| `POST register/resend` | `auth-register-resend` | 5 / - / - | verification handle |
| `POST forgot-password` | `auth-forgot-password` | 5 / - / - | email |
| `POST reset-password` | `auth-reset-password` | 10 / - / - | verification handle |
| `POST password/change` | `auth-password-change` | 10 / - / 10 | account id from the token |
| `POST email/change` | `auth-email-change` | 10 / - / 10 | account id from the token |
| `POST email/change/verify` | `auth-email-change-verify` | 20 / - / - | verification handle |
| `POST email/change/resend` | `auth-email-change-resend` | 5 / - / - | verification handle |
| `POST logins/link` | `auth-external-link` | 10 / - / 10 | account id from the token |
| `POST refresh` | `auth-refresh` | 30 / - / - | none |
| `POST login/two-factor` | `auth-two-factor-login` | 10 / - / - | challenge |
| `POST login/two-factor/send` | `auth-two-factor-send` | 10 / - / - | challenge |
| `POST two-factor/methods/{method}/setup`, `.../confirm`, `POST two-factor/disable` | `auth-two-factor-management` | 10 / - / 10 | account id from the token |

The constants are in `AuthenticationRateLimitPolicies`. Endpoints that are not mapped have no policy. Subject limits other than the ones shown are off by default and can be set per policy.

### Login, lockout and enumeration

- Failed password logins count toward Identity lockout (`lockoutOnFailure: true`). Wrong password, unknown user, locked account and unconfirmed account all return the same 401. Identity's failed-attempt counter can lose increments under parallel requests, which is why the per-account ceiling exists.
- `password/change` does not count toward lockout, so a stolen session could otherwise guess the current password; the per-account limit covers that.
- **Registration:** by default the password policy is checked before the account lookup, so a weak password returns 400 for every email address. If you set `Authentication:Verification:ValidatePasswordBeforeAccountLookup` to `false`, a weak password gets 400 for an unused email and 202 for a registered one, and anyone can use that to find registered emails.
- Response timing is not equalized, so an attacker who measures it may still tell accounts apart.

### Replacing the limiter and running several instances

The built-in limiter counts in memory, so with several instances each one counts separately, and a client can send up to the limit to each instance. Register your own `IAuthenticationRateLimiter` (for example backed by Redis) to share counters; it is a singleton, and an unknown policy name should be allowed. The library ships no distributed limiter. Clients behind one proxy share an address, so configure trusted forwarded headers.

## License

Distributed under the MIT License. See [LICENSE](./LICENSE) for more information.

## Refresh Token Management

Refresh-token support is optional. Existing applications do not issue or require refresh tokens unless they explicitly call `AddRefreshToken()`.

### Enable refresh tokens with EF Core

Register the EF store after the core refresh-token feature. The application DbContext must include the refresh-token entity in its model:

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddEfStores<ApplicationDbContext, IdentityUser<int>, IdentityRole<int>, int>()
    .AddEfRefreshTokenStore<ApplicationDbContext, IdentityUser<int>, IdentityRole<int>, int>()
    .AddRefreshToken(options => {
        options.TokenLifetime = TimeSpan.FromDays(30);
        options.AbsoluteSessionLifetime = TimeSpan.FromDays(90);
        options.RevokeFamilyOnReuse = true;
    })
    .UseJwt(JwtBearerDefaults.AuthenticationScheme, options => {
        // Configure signing key and token validation as usual.
    });
```

In the consumer DbContext, add the entity configuration:

```cs
protected override void OnModelCreating(ModelBuilder modelBuilder) {
    base.OnModelCreating(modelBuilder);
    modelBuilder.AddRefreshTokenEntity<int>();
}
```

Create and apply an EF Core migration after adding the entity. The EF store requires a relational EF Core provider because token rotation is performed transactionally. The raw refresh token is never persisted; only its SHA-256 hash is stored.

### Endpoints

Map sessions explicitly with `MapSessionApi<TUser, TKey>()` after registering `AddRefreshToken()`. The refresh endpoint is counted under the `auth-refresh` policy when you enable [rate limiting](#rate-limiting-and-brute-force-protection); without it the endpoint is not throttled by the library. When running behind a reverse proxy, configure trusted forwarded headers so the limiter sees the actual client address.

| Endpoint | Behavior |
| --- | --- |
| `POST /refresh` | Rotates the supplied refresh token and issues a new access token |
| `POST /logout` | Revokes the session associated with the supplied refresh token |
| `POST /logout/all` | Revokes all sessions for the authenticated user and rotates the security stamp, so issued access tokens and cookie sessions stop working too |

JWT clients send `{ "refreshToken": "..." }` in the request body to `/refresh` and `/logout`. Cookie authentication uses the configured HttpOnly refresh-token cookie. Cookie mode defaults to a Secure, HttpOnly, SameSite=Strict cookie named `__Host-runtimeapps-refresh`; applications may configure its name, path, and SameSite mode. If SameSite=None is selected, Secure is required. Cross-origin browser clients are admitted through `CookieSessionOptions.TrustedOrigins`, not through CORS; see [Cookie sessions, CSRF and CORS](#cookie-sessions-csrf-and-cors) before changing cookie defaults.

### Sessions and security behavior

Each successful login creates a separate session (token family). Refresh rotates the token within that family. Reuse of a consumed token revokes only that family, not the user's other sessions. Logout revokes the current family; logout-all revokes all families belonging to the authenticated user. The built-in password-change and add-password endpoints also revoke all refresh-token sessions after a successful password update. Applications implementing password-reset or credential-change flows outside these endpoints should call `ISessionRevocationService<TUser>.RevokeAllSessionsAsync(user)` after a successful change (see [Account status, sessions and revocation](#account-status-sessions-and-revocation)). Calling `IRefreshTokenService<TKey>.RevokeAllAsync(userId)` on its own revokes refresh tokens but leaves issued access tokens valid.

Refresh tokens are bearer credentials. Clients must store them securely and must not log them. Browser applications should prefer HttpOnly cookies over localStorage. Serialize refresh requests: with strict reuse detection, retrying an old token after a successful rotation (for example, after losing the response) is treated as replay and revokes that session. See [Simultaneous refresh](#simultaneous-refresh-and-single-flight-clients).

Revoking refresh tokens does not by itself invalidate access JWTs already issued. The library's session validation (on by default, see [Access JWTs](#access-jwts)) rejects them once the user's security stamp is rotated; with it disabled they remain valid until they expire. Keep access-token lifetimes appropriately short either way.

### Session lifetime

A session has two limits:

- `TokenLifetime` (default 30 days) is how long one refresh token stays valid. Every rotation issues a new token with a fresh `TokenLifetime`.
- `AbsoluteSessionLifetime` (default 90 days) is how long the whole session lives, counted from the login that created it. Rotation never extends it: each replacement token expires at the earlier of `now + TokenLifetime` and the session's absolute expiry. The last token of a session therefore expires exactly at the absolute limit, after which `/refresh` returns 401 and the user must sign in again.

A stolen refresh token that keeps rotating can no longer keep a session alive forever. The absolute expiry is fixed when the session is created and copied to every replacement, so changing `AbsoluteSessionLifetime` only affects sessions created afterwards. In cookie mode the refresh cookie's expiry follows the capped token expiry; in JWT mode `refreshTokenExpireDate` does.

| Option | Default | Validation (checked at startup) |
| --- | --- | --- |
| `TokenLifetime` | 30 days | Greater than zero |
| `AbsoluteSessionLifetime` | 90 days | At least `TokenLifetime` |
| `CleanupRetention` | 30 days | At least `TokenLifetime` |
| `CleanupBatchSize` | 1000 | Between 1 and 10000 |

If you raise `TokenLifetime` above 30 days, raise `CleanupRetention` too; above 90 days, also raise `AbsoluteSessionLifetime`. Startup fails with a message naming the rule that was violated, even if you never call cleanup.

`/refresh` answers 401 for every credential failure: unknown, expired, revoked, reused or past-the-absolute-limit tokens, and accounts that are no longer allowed to sign in. Clients cannot tell these cases apart, by design. Other statuses keep their meaning: 400 for a malformed body, 403 with code `forbidden_origin` when the `Origin` header is not trusted in cookie mode, and 429 when the rate limit is exceeded.

### Simultaneous refresh and single-flight clients

A refresh token can be used once. The first request that presents it rotates it; any later request with the same token is a replay. With `RevokeFamilyOnReuse` (the default), a replay revokes the whole session, including the new token the first request received. Rotation itself is atomic in the database, so exactly one of two simultaneous requests succeeds, but the loser ends the session:

| Situation | Result |
| --- | --- |
| Two requests (two tabs, or two failed API calls that both trigger a refresh) send the same token at once | One gets 200 with a new token. The other gets 401 and the session is revoked, so the new token stops working too and the user must sign in again |
| The response is lost after the server rotated (network failure, closed tab) and the client retries with its old token | Treated as replay: 401 and the session is revoked |
| An old token is presented after the session was already revoked | 401 |

The server cannot tell a careless client from an attacker holding a copy of the token, so the library does not add a grace period. Clients must make sure only one refresh is in flight per session:

- **One request at a time in a tab.** Share a single promise for all callers that need a refresh.
- **One request at a time across tabs.** Use the Web Locks API (`navigator.locks`) and read the stored credentials after acquiring the lock, because another tab may already have refreshed.
- **Do not blindly retry an ambiguous failure.** If a refresh request fails without a response, the client cannot know whether the server rotated. Treat the session as ended and ask the user to sign in, rather than retrying with the old token.

JWT client example (TypeScript):

```ts
// `tokenStore` stands for your own storage wrapper (for example around localStorage or secure storage).
let inFlight: Promise<string> | null = null;

export function refreshAccessToken(): Promise<string> {
  // Callers in this tab share one request.
  inFlight ??= navigator.locks
    .request("runtimeapps-refresh", async () => {
      // Read after taking the lock: another tab may have refreshed while we waited.
      const current = tokenStore.read();
      if (current.accessTokenExpiresAt - Date.now() > 30_000) {
        return current.accessToken;
      }

      const response = await fetch("/api/session/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refreshToken: current.refreshToken }),
      });
      if (!response.ok) {
        tokenStore.clear();
        throw new Error("Session ended");
      }

      const next = await response.json();
      tokenStore.write(next); // store the new refresh token before using the access token
      return next.authenticationToken as string;
    })
    .finally(() => {
      inFlight = null;
    });

  return inFlight;
}
```

Cookie clients do the same without handling the token: the browser sends the newest cookie, so a request that waits for the lock and then calls `/refresh` sends the rotated token and is valid. The lock is still needed so two tabs never send the same cookie value at the same instant.

### Retention and cleanup

Every refresh leaves the rotated token behind as a revoked row. That history is useful for reuse detection and security investigation, but it grows without bound unless it is removed. Cleanup is an explicit operation: the library never schedules it.

```cs
var cleanup = scope.ServiceProvider.GetRequiredService<IRefreshTokenCleanupService<int>>();
var batchSize = scope.ServiceProvider.GetRequiredService<IOptions<RefreshTokenOptions>>().Value.CleanupBatchSize;

int deleted;
do {
    deleted = await cleanup.CleanupAsync(cancellationToken);
} while(deleted >= batchSize);
```

- `CleanupAsync` deletes at most `CleanupBatchSize` records per call and returns the number deleted. Call it until a batch comes back smaller than the batch size. This keeps every statement short and lets you stop between batches.
- A record is deleted only when it was revoked or rotated more than `CleanupRetention` ago, or it was never revoked and expired more than `CleanupRetention` ago. A token that is still valid is never deleted.
- `CleanupRetention` must be at least `TokenLifetime`. A consumed token stays recorded for at least as long as it could have been valid, so presenting it still counts as reuse and revokes the session. After retention, a rotated token in a session that is still active is removed; presenting it later returns 401 but no longer revokes the session.
- Revoked rows are kept for `CleanupRetention` after revocation (including logout and logout-all), which is the window available for investigating an incident. Use a longer retention if you need more.
- Running cleanup on several instances at the same time is safe. No HTTP endpoint is exposed for cleanup.
- The EF store indexes `TokenHash` (unique), `(FamilyId, RevokedAt)`, `(UserId, RevokedAt)`, `ExpiresAt` and `RevokedAt`. The last two serve the two branches of the cleanup query.

The [cookie authentication sample](./Samples/RuntimeApps.Authentication.Sample.CookieAuthentication/RefreshTokenCleanupWorker.cs) schedules cleanup with a `BackgroundService`.

### Custom persistence

Applications that do not use the EF integration can implement `IRefreshTokenStore<TKey>` and register it before startup. Store implementations must make `TryRotateAsync` atomic: consuming the old token and persisting its replacement must succeed or fail as one operation. A non-atomic implementation is not safe for production use.

Custom stores must persist `RefreshToken.AbsoluteExpiresAt` and return it unchanged. A record that comes back without a value is treated as already expired, so a store that drops the field fails closed instead of allowing endless sessions. To support cleanup, also implement `IRefreshTokenCleanupStore<TKey>`: `DeleteInactiveAsync` deletes at most `batchSize` inactive records and must never delete a token that is still valid. Stores that do not implement it keep working; only `CleanupAsync` throws, with a message naming the missing interface.


## Account status, sessions and revocation

A session is only as trustworthy as the account behind it. The library separates three questions: may this account sign in or hold a session right now (the account status policy), which of the credentials it already issued still work (session validation), and how a session is ended on purpose (revocation).

### Account status policy

`IAccountStatusPolicy<TUser>` decides, for one purpose at a time, whether an account may proceed:

```cs
public interface IAccountStatusPolicy<TUser> where TUser : class {
    Task<AccountStatusResult> EvaluateAsync(TUser user, AccountStatusPurpose purpose, CancellationToken cancellationToken = default);
}
```

The purposes are `PasswordLogin`, `ExternalLogin`, `TwoFactor`, `Refresh`, `SessionValidation` and `RegistrationCompletion`. The result is one of three outcomes:

| Outcome | Meaning | Example |
| --- | --- | --- |
| `Allowed` | The account may proceed | A confirmed, unlocked account |
| `Temporary` | Denied for now; nothing is destroyed | A lockout that will end |
| `Permanent` | Denied until an administrator or the user fixes the account | Suspended, pending deletion, unconfirmed email |

An unset result (`default(AccountStatusResult)`) is `Permanent`, so a policy that forgets to answer denies. The `Reason` string is for logs and audit only. It is never copied into an HTTP response: login, refresh and session validation answer with the same generic 401 whatever the reason, so the policy cannot be used to find out whether an account exists or why it is blocked.

`DefaultAccountStatusPolicy` treats an active lockout as `Temporary`, and an unconfirmed email or a refusal by `SignInManager.CanSignInAsync` as `Permanent`. An account that registered by email but never confirmed it can still sign in with an external provider: the email rule is skipped for `ExternalLogin`, and whether an unconfirmed address is acceptable there is decided by `RequireEmailVerificationForExternalLogins`. The policy runs before a password login or second factor succeeds, when a refresh token is rotated, and while a cookie session or access token is validated.

### Custom user models

No base class is needed. Add your own state to your user type and wrap the default policy:

```cs
public sealed class AppUserStatusPolicy(DefaultAccountStatusPolicy<AppUser, int> inner) : IAccountStatusPolicy<AppUser> {
    public async Task<AccountStatusResult> EvaluateAsync(AppUser user, AccountStatusPurpose purpose, CancellationToken cancellationToken = default) {
        if(user?.IsSuspended == true)
            return AccountStatusResult.Permanent("suspended");
        if(user?.DeletionRequestedAt != null)
            return AccountStatusResult.Permanent("pending deletion");
        return await inner.EvaluateAsync(user, purpose, cancellationToken);
    }
}

builder.Services.AddScoped<DefaultAccountStatusPolicy<AppUser, int>>();
builder.Services.AddScoped<IAccountStatusPolicy<AppUser>, AppUserStatusPolicy>();   // after AddRuntimeAppsAuthentication
```

A suspension takes effect on the next sign-in, the next refresh and the next session validation without any further code. To also end the sessions that exist, call `ISessionRevocationService<AppUser>.RevokeAllSessionsAsync(user)` when you suspend, or use the administrator endpoint below.

### What ends which credential

Three kinds of credential exist: refresh tokens, cookie sessions and access JWTs. The security stamp is the switch that invalidates the last two. Rotating it does not touch refresh tokens, so a client whose access token is rejected recovers by refreshing, and receives claims that are current.

| Event | Refresh tokens | Cookie session | Access JWT |
| --- | --- | --- | --- |
| Password change, add password, password reset | All revoked | Rejected at the next validation | Rejected on the next request |
| External login unlinked or neutralized | All revoked | Rejected at the next validation | Rejected on the next request |
| Administrator two-factor reset | All revoked | Rejected at the next validation | Rejected on the next request |
| `POST /logout/all` | All revoked | Rejected at the next validation | Rejected on the next request |
| `DELETE admin/users/{userId}/sessions` | All revoked | Rejected at the next validation | Rejected on the next request |
| Email, user name, phone number or two-factor flag changed through Identity's `UserManager` | Kept | Rejected at the next validation | Rejected on the next request |
| Role or claim changed | Kept | Claims refresh at the next validation | Unchanged until it expires, unless you opt in below |
| Temporary lockout | Rotation refused, token kept | Rejected at the next validation | Rejected on the next request |
| Permanent denial (suspended, unconfirmed, `CanSignIn` false) | All revoked at the next refresh | Rejected at the next validation | Rejected on the next request |
| User deleted | All revoked at the next refresh | Rejected at the next validation | Rejected on the next request |
| `POST /logout` | The session's family is revoked | Cookie removed | Unchanged until it expires |

Revoking refresh tokens alone never invalidates an access token that was already issued, and `POST /logout` ends one session only. A user's other devices keep working until their access artifacts expire or are rejected by a rotated stamp.

### Cookie sessions

`AddCookieSession` and `AddCookieAuthenticationSessionIssuer` run ASP.NET Core Identity's own `SecurityStampValidator` on the session cookie, so the validation logic is Identity's and not a copy. When the stamp no longer matches, or the policy denies the account, the cookie is rejected and removed. This also works for a cookie scheme you register yourself with `AddCookie`, as long as `CookieSessionOptions.Scheme` names it; your own `OnValidatePrincipal` handler is kept and runs after the check.

```cs
.AddCookieSession(options => {
    options.ValidateSession = true;                           // default
    options.ValidationInterval = TimeSpan.FromMinutes(5);     // default: Identity's 30 minutes
});
```

The check runs once per `ValidationInterval` per session, not on every request, so a revoked cookie session can keep working for up to that long. A shorter interval closes the window and costs one user lookup per interval per session; `TimeSpan.Zero` checks every request. The interval sets Identity's global `SecurityStampValidatorOptions.ValidationInterval`, so it applies to every cookie scheme that uses Identity's validator. A negative value fails at startup, and `ValidateSession = false` turns the check off.

`SignInManager<TUser>` resolves to the library's sign-in manager so that the policy runs during validation. If you register your own derived `SignInManager<TUser>`, it is kept, and the policy is not asked for cookie sessions (the stamp is still checked).

### Access JWTs

`UseJwt` adds a `session_version` claim to every access token: a one-way hash of the user's security stamp. The stamp itself never appears in a token. On each request the API loads the user, compares the claim with the current stamp in fixed time and asks the policy. An unknown user, a missing or different version and any denial fail the token with an ordinary 401 that carries no explanation.

```cs
.UseJwt("Bearer", options => { /* ... */ })
.AddJwtSessionValidation("Bearer", options => {
    options.Enabled = true;                           // default
    options.ClaimType = "session_version";            // default
    options.CacheDuration = TimeSpan.Zero;            // default: check every request
    options.Domain = "runtimeapps.session-version.v1:"; // default; see below
});
```

This is on by default, and it has a cost: one user lookup and one policy evaluation per authenticated request. Two ways to reduce it:

- Keep access tokens short (a few minutes) and rely on refresh, with `Enabled = false`. Revocation then takes effect within the token lifetime, with no per-request cost.
- `Domain` is mixed into the hash of the stamp. Give applications that share users different values and a token of one is not accepted by the other; change it and every access token stops working once, while refresh tokens still work. It is not a secret and not a security boundary, because tokens are signed. All instances of one application must use the same value, and a `JwtProvider` you build yourself needs it as its `sessionVersionDomain` argument.
- Set `CacheDuration` to remember a successful check in process memory, per user and session version. Every revocation, suspension and deletion is then delayed by up to that duration, and each server instance has its own cache.

Tokens that carry no `session_version` are rejected while validation is enabled. That includes tokens from a custom `IJwtProvider`, and tokens issued before the upgrade. Applications that issue tokens some other way must set `Enabled = false`, or add the claim themselves with `JwtProvider`'s `sessionVersionClaimType` constructor argument. Issuing fails with an explicit error if the user store supplies no security stamp, because the token could never be validated.

### Ending sessions

`ISessionRevocationService<TUser>` is the one place that ends sessions. `RevokeAllSessionsAsync(user)` revokes every refresh token and then rotates the stamp; `InvalidateAccessTokensAsync(user)` rotates the stamp only. The built-in password, external-login, two-factor-reset and logout-all flows use it, and so should your own credential-change flows. If the stamp cannot be rotated the call throws, because a silent failure would leave issued tokens valid. Rotating the stamp also invalidates the user's pending Identity password-reset and email-confirmation tokens and email or SMS two-factor codes.

`MapAdminUserApi` maps `DELETE admin/users/{userId}/sessions` into its administrator group. It ends every session of the user and answers 204 (also when the user had none) or 404 for an unknown user, and it returns no token. It requires the `Administrator` role or the policy you pass, and in cookie mode a trusted Origin. Pass `mapSessionRevocation: false` to leave it out.

Roles and claims are copied into a JWT when it is issued. To make a role or claim change take effect before the token expires, opt in on the user role and claim endpoints:

```cs
app.MapGroup("api/user")
    .RequireAuthorization("ManageUserRole")
    .MapUserRoleManageApi<IdentityUser<int>>()
    .MapUserClaimManageApi<IdentityUser<int>>();
```

After a successful change the user's stamp is rotated. Their next request fails with 401, and a refresh returns a token with the new roles. It is off by default because the rotation also invalidates the user's pending reset and confirmation tokens. Mapping fails at startup if the option is on and `ISessionRevocationService` is not registered. Role-level claim changes affect many users and are not covered.

### Security notes

- A temporary lockout rejects existing cookie sessions and access tokens as well as new sign-ins. Anyone who can trigger a lockout (by failing a password enough times) can therefore also sign the account out. If you prefer that existing sessions survive a lockout, return `Allowed` for `SessionValidation` when the user is only locked out.
- A user whose account is locked is not told why, and neither is an attacker: every denial is the same 401.
- A refresh denied by a temporary lockout does not consume the token, so the client succeeds after the lockout ends.

### Upgrade notes

- `RefreshTokenService<TKey>` is now `RefreshTokenService<TUser, TKey>` and takes `IUserManager<TUser>` and `IAccountStatusPolicy<TUser>`. Applications that register refresh tokens through `AddRefreshToken` are not affected; code that constructed the service by hand must pass them. A permanent denial or a missing user now revokes that user's sessions during rotation, and `/refresh` no longer repeats the check.
- Access JWTs now carry `session_version` and are rejected without it. Existing tokens stop working once, at the upgrade; clients with a refresh token recover by refreshing. Set `JwtSessionValidationOptions.Enabled = false` to keep the old behavior.
- `JwtProvider<TUser, TKey>` has a second constructor with a `sessionVersionClaimType` argument. The three-argument constructor still issues no session version.
- Cookie sessions are now validated against the security stamp. Set `CookieSessionOptions.ValidateSession = false` to keep cookies valid until they expire.
- `logout/all`, password reset, password change, add password, external-login unlinking and the administrator two-factor reset now also rotate the security stamp. The password flows already did; the others did not.
- `SignInManager<TUser>` resolves to the library's `RuntimeAppsSignInManager` unless you registered your own, so direct uses of `SignInManager<TUser>` now get its two-factor handling.
- `IUserSecurityStampManager<TUser>` is new, is implemented by `RuntimeAppsUserManager` and resolves to the same scoped instance as the other manager interfaces.
- `UserAccountService` gained trailing optional constructor parameters, `IAccountStatusPolicy<TUser>` and `ISessionRevocationService<TUser>`. `TwoFactorLoginService` now takes the policy in place of its own eligibility logic.
- Register a custom `IAccountStatusPolicy<TUser>` after `AddRuntimeAppsAuthentication`; the default is registered with `TryAdd`, so an earlier registration also wins.

## Cookie sessions, CSRF and CORS

This section applies to applications that use `.AddCookieSession(...)` or `.AddCookieAuthenticationSessionIssuer(...)`, and to the refresh-token cookie. JWT applications that send the token in an `Authorization` header are not exposed to CSRF, and none of the checks below run for them.

### Cookie defaults and what is validated at startup

`AddCookieSession` is the recommended registration. One call registers the session cookie scheme with hardened defaults and the cookie session issuer, and one options class, `CookieSessionOptions`, holds every common setting:

```cs
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddCookieSession(options => {
        options.TrustedOrigins.Add("https://app.example.com");
        options.ExpireTimeSpan = TimeSpan.FromHours(4);
    });
```

| `CookieSessionOptions` | Default | Meaning |
| --- | --- | --- |
| `Scheme` | `Cookies` | Name of the cookie authentication scheme. |
| `CookieName` | `__Host-runtimeapps-session` | Cookie name. |
| `SameSite` | `Lax` | `Strict`, `Lax` or `None`. |
| `ExpireTimeSpan` | 8 hours | Lifetime of the ticket; must be greater than zero. |
| `SlidingExpiration` | `true` | Renew the ticket on activity. |
| `IsPersistent` | `false` | Whether the cookie outlives the browser session. |
| `TrustedOrigins` | empty | Extra origins allowed to send state-changing requests (see below). |

The library fixes `Secure` (always), `HttpOnly`, `Path=/` and a host-only cookie, and answers 401 or 403 instead of redirecting to a login page. For rarer settings (events, ticket store), the second parameter is a callback on the real `CookieAuthenticationOptions`. It runs after the library's defaults, and the validator below still judges the result:

```cs
.AddCookieSession(options => { /* ... */ }, cookie => cookie.Events.OnSignedIn = OnSignedIn)
```

Do not also call `AddCookie` for the same scheme; startup fails with a duplicate-scheme error. Calling `AddCookieSession` twice throws.

If you need to own the `AddCookie` registration, call `AddCookie(...)` yourself and add `.AddCookieAuthenticationSessionIssuer(...)` instead. Then `CookieName`, `SameSite`, `ExpireTimeSpan` and `SlidingExpiration` on `CookieSessionOptions` are ignored, because your `AddCookie` settings apply.

Either way, one validator checks the session cookie on startup and refuses to start if it is weak. Its checks apply only to the scheme named by `CookieSessionOptions.Scheme`, and that scheme must be a registered cookie scheme.

| Setting | Rule |
| --- | --- |
| `Cookie.SecurePolicy` | Must be `Always`. The ASP.NET Core default (`SameAsRequest`) is rejected. |
| `Cookie.HttpOnly` | Must be `true`. |
| `Cookie.Domain` | Must not be set. A host-only cookie is never sent to sibling subdomains. |
| `Cookie.SameSite` | `Strict`, `Lax` or `None`. `Unspecified` is rejected; `None` requires Secure. |
| `Cookie.Name` | Required, and must be a valid cookie name. |
| `__Host-` prefix | Requires Secure, `Path = "/"` and no Domain. |
| `__Secure-` prefix | Requires Secure. |
| `ExpireTimeSpan` | Greater than zero. |
| `TrustedOrigins` | Each entry an absolute http or https origin without path, query, fragment or user info. |

Prefixes are matched case-insensitively, as browsers do. Every problem is reported in one exception.

The refresh-token cookie (`RefreshTokenOptions`) follows the same name, prefix and SameSite rules and must be HttpOnly with no Domain. Its path must start with `/`. It stays Secure by default, but `CookieSecure = false` is still allowed for local HTTP development unless a `__Host-` or `__Secure-` prefix or `SameSite=None` requires Secure. Do not turn Secure off in production.

### CSRF protection

A browser attaches cookies to a request no matter which site started it, so a cookie-authenticated endpoint that changes state needs its own defense. SameSite helps but is not the whole answer: it does not cover requests from sibling subdomains, and `SameSite=None` is needed for cross-site clients.

The library uses a stateless check of the `Origin` header, which browsers set on cross-origin requests and scripts cannot forge. In cookie mode it applies to every non-safe request (anything except `GET`, `HEAD`, `OPTIONS` and `TRACE`) on these endpoints:

- login, external login, and two-factor login and send;
- account management;
- admin user, admin two-factor, role, user-role, claim and role-claim management;
- refresh, logout and logout-all.

A request passes only when it has exactly one `Origin` header and that origin is either the application's own origin (the request's scheme and host) or an entry in `CookieSessionOptions.TrustedOrigins`. Otherwise the endpoint answers `403` with a problem body whose `code` is `forbidden_origin`, before any work is done. Origins are compared in canonical form, so `https://App.Example.com:443` matches `https://app.example.com`. A malformed entry fails startup.

Registration, email verification, resend and the forgot and reset password endpoints are not covered, because they act on no session. They stay protected by their own capabilities and the rate limiter.

Things to know:

- **Non-browser clients that use cookies** must send an `Origin` header that matches. Bearer-token clients are unaffected.
- **Behind a reverse proxy**, the application's own origin is computed from the request. Configure `UseForwardedHeaders` (and `KnownProxies` or `KnownNetworks`) so that scheme and host are the public ones, or list the public origin in `TrustedOrigins`.
- **`Origin` is not consulted from CORS configuration.** `TrustedOrigins` is its own allowlist and is never derived from your CORS policy.
- **Your own endpoints** can use the same check. Call `RequireTrustedOrigin()` on an endpoint or a route group:

```cs
app.MapGroup("api/orders").RequireAuthorization().RequireTrustedOrigin();
```

#### Optional: antiforgery tokens as a second layer

Applications that want a token as well can use ASP.NET Core antiforgery next to `RequireTrustedOrigin()`. The library ships no code for this. Issue a token to the signed-in user and check it in a filter:

```cs
builder.Services.AddAntiforgery(options => options.HeaderName = "X-CSRF-TOKEN");

app.MapGet("/csrf", (HttpContext context, IAntiforgery antiforgery) =>
    Results.Ok(new { token = antiforgery.GetAndStoreTokens(context).RequestToken })).RequireAuthorization();

public static TBuilder RequireAntiforgeryToken<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder =>
    builder.AddEndpointFilter(async (context, next) => {
        var http = context.HttpContext;
        if(HttpMethods.IsGet(http.Request.Method) || HttpMethods.IsHead(http.Request.Method) ||
            HttpMethods.IsOptions(http.Request.Method) || HttpMethods.IsTrace(http.Request.Method))
            return await next(context);

        var antiforgery = http.RequestServices.GetRequiredService<IAntiforgery>();
        if(!await antiforgery.IsRequestValidAsync(http))
            return TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: "Bad Request",
                detail: "The antiforgery token is missing or invalid.");
        return await next(context);
    });

app.MapPost("api/orders", handler).RequireAuthorization().RequireTrustedOrigin().RequireAntiforgeryToken();
```

The client calls `/csrf` after signing in and sends the token in the `X-CSRF-TOKEN` header. Tokens are bound to the signed-in user, so one issued to another user is rejected. Call `/csrf` again after login, because the user changes. The library's own endpoints are not wrapped by this filter; apply it to a group you control, or accept the Origin check alone, which already covers them.

### CORS is not CSRF protection

CORS decides which origins may *read* a response in the browser. It does not stop the server from receiving and acting on a request, and a "simple" cross-site request is sent with cookies without any CORS preflight. Do not rely on a CORS policy to protect a cookie session.

If a browser client on another origin must call the API with credentials, the CORS policy needs all of the following:

- exact origins in `WithOrigins(...)`. `*` cannot be combined with credentials, and `SetIsOriginAllowed(_ => true)` defeats the purpose by reflecting any origin;
- `AllowCredentials()`;
- the same origins listed in `CookieSessionOptions.TrustedOrigins`, because CORS alone will not admit them;
- the client must send requests with `credentials: "include"`.

```cs
builder.Services.AddCors(cors => cors.AddPolicy("spa", policy => policy
    .WithOrigins("https://app.example.com")
    .AllowCredentials()
    .WithHeaders("Content-Type")
    .WithMethods("GET", "POST", "PUT", "DELETE")));

app.UseCors("spa");
```

### Deployment examples

**Same origin.** The SPA and the API are served from `https://app.example.com`. Use a `__Host-` cookie with `SameSite=Lax` (or `Strict`). No CORS and no `TrustedOrigins` are needed, because the browser's `Origin` equals the application's own origin. This is the simplest and strongest setup.

**Same site, different origins.** The SPA is on `https://app.example.com` and the API on `https://api.example.com`. Keep the cookie host-only on the API, use `SameSite=Lax` (requests between these origins are same-site), add `https://app.example.com` to `TrustedOrigins`, and configure CORS with `AllowCredentials()` for that exact origin. Do not set `Cookie.Domain` to share the cookie across subdomains: the library rejects it, because every sibling subdomain would then receive it.

**Cross site.** The SPA is on `https://app.example.com` and the API on `https://api.other.net`. The cookie must be `SameSite=None; Secure`, so set `options.SameSite = SameSiteMode.None` in `AddCookieSession` (the default `__Host-` name stays valid). List the SPA origin in `TrustedOrigins` and configure credentialed CORS for it. Browsers are phasing out cookies sent in third-party contexts, so this setup may stop working without notice. Prefer one of the setups above, or use JWT with refresh tokens in the request body for cross-site clients.

The [cookie sample](./Samples/RuntimeApps.Authentication.Sample.CookieAuthentication) reads `TrustedOrigins` from configuration.

### Upgrade notes

- Applications can replace `AddCookie(...)` plus `AddCookieAuthenticationSessionIssuer(...)` with `AddCookieSession(...)`. `AddCookieSession` defaults to an 8-hour ticket (ASP.NET Core's own default is 14 days), a `__Host-runtimeapps-session` cookie and 401/403 answers instead of login redirects. Keep your own `AddCookie` and the issuer-only method if you rely on different defaults.
- The session cookie scheme must satisfy the rules above. The most common failure is a bare `.AddCookie()`, which leaves `SecurePolicy` at `SameAsRequest`. The exception names every violated rule. A cookie issuer whose scheme is not a registered cookie scheme also fails startup.
- `RefreshTokenOptions.AllowedOrigins` is removed. Use `CookieSessionOptions.TrustedOrigins`. It now covers every endpoint listed above, not only refresh and logout.
- A rejected origin now returns a problem body with code `forbidden_origin` (it was an empty 403), and the check applies in cookie mode to login, account and admin endpoints too.
- `logout/all` called from an untrusted origin now returns 403 before the authentication check, where an unauthenticated call used to return 401.
- A request with a malformed JSON body still gets 400 before the origin check, because the framework binds the body before endpoint filters run.
- Single-page applications on a different origin must be added to `TrustedOrigins` (and to your CORS policy), or their state-changing requests receive 403.
- Refresh-cookie validation is stricter: prefixes are matched case-insensitively and `SameSite.Unspecified` is rejected.
- The JWT bearer flow is unchanged.

## EF Core integration

### Identity stores

`AddEfStores<TDbContext, TUser, TRole, TKey>()` registers the ASP.NET Core Identity EF stores. `TDbContext` can be any `DbContext`: it does not have to derive from `IdentityDbContext`, but its model must contain the default Identity entities for your user, role and key types (`TUser`, `TRole`, `IdentityUserClaim<TKey>`, `IdentityUserRole<TKey>`, `IdentityUserLogin<TKey>`, `IdentityUserToken<TKey>`, `IdentityRoleClaim<TKey>`). The application fails at startup with a message listing any missing entity. Custom claim, login, token or user-role entity types (the eight-argument `IdentityDbContext`) are not supported by the built-in stores; implement your own stores for that case (see the Custom Store sample).

### Model configuration

Add the entities of the features you use in `OnModelCreating`. Each method is independent; call only the ones you need:

```cs
protected override void OnModelCreating(ModelBuilder modelBuilder) {
    base.OnModelCreating(modelBuilder);
    modelBuilder.AddRefreshTokenEntity<int>();
    modelBuilder.AddVerificationRequestEntity<int>();
}
```

Table names or schemas can be changed with ordinary EF Core calls afterwards, for example `modelBuilder.Entity<RefreshToken<int>>().ToTable("RefreshTokens", "auth")`.

### Supported providers and limitations

- Refresh-token and verification stores require a **relational** provider. Rotation, resend and send limits use transactions and conditional updates; EF InMemory is not supported and throws `NotSupportedException`.
- The repository's tests run against SQLite. SQL Server and PostgreSQL are expected to work but are not covered by automated tests in this repository.
- Transactions run inside the DbContext execution strategy, so `EnableRetryOnFailure` (and equivalent provider settings) is supported.
- Verification create and resend use `Serializable` transactions. Under heavy concurrency, providers can abort a transaction (deadlock or serialization failure). Configure a retrying execution strategy if this matters for your workload.
- `VerificationRequest.CodeVerifier` uses an empty string as an "initial" marker. Providers that treat empty strings as `NULL` (for example Oracle) are not supported.
- Dates are stored with `DateTimeOffsetToBinaryConverter` (a `bigint`, millisecond precision) so that expiry comparisons work on every relational provider, including SQLite.
- `UserId` columns do not have a foreign key to your users table. Rows for deleted users remain until they expire, and the refresh endpoint rejects (and revokes) a refreshed session whose user no longer exists. To add a foreign key, configure it in your own `OnModelCreating` (for example `modelBuilder.Entity<RefreshToken<int>>().HasOne<IdentityUser<int>>().WithMany().HasForeignKey(token => token.UserId).OnDelete(DeleteBehavior.Cascade)`) and remove orphaned rows before applying the migration. Removing old rows is the application's responsibility; see [Retention and cleanup](#retention-and-cleanup).

### Migration impact

Adding entities requires a migration for the tables you enable. When upgrading an existing database that already contains the verification tables, add two nullable columns to `AuthenticationVerificationSends`:

| Column | Type |
| --- | --- |
| `CustomPurpose` | `nvarchar(128)` / provider equivalent, nullable |
| `CustomChannel` | `nvarchar(128)` / provider equivalent, nullable |

`dotnet ef migrations add <Name>` generates this change. Existing rows keep `NULL` values, which match requests without a custom purpose or channel. Send limits and "supersede pending request" behavior are now scoped per custom purpose and custom channel, so two different custom purposes for the same destination no longer affect each other. No other column, index or table name changes were made.

#### Refresh-token table

New applications only need `dotnet ef migrations add <Name>` after calling `AddRefreshTokenEntity<TKey>()`. An application that already created `AuthenticationRefreshTokens` from an earlier build needs two changes:

| Change | Detail |
| --- | --- |
| Column `AbsoluteExpiresAt` | `bigint` / provider equivalent, **not null**, same encoding as `ExpiresAt` |
| Index on `RevokedAt` | Non-unique; used by cleanup |

Backfill `AbsoluteExpiresAt` from `ExpiresAt` in the same migration (`UPDATE AuthenticationRefreshTokens SET AbsoluteExpiresAt = ExpiresAt`). Existing sessions then end no later than the token they hold today. A row left at the default value is treated as expired, so its user signs in again; this is the safe failure, not data loss. See the cookie sample's `AddRefreshTokenSessionHardening` migration for a complete example.

New options have defaults (`AbsoluteSessionLifetime` 90 days, `CleanupRetention` 30 days, `CleanupBatchSize` 1000). Applications that set `TokenLifetime` above 30 days must also set `CleanupRetention`, and above 90 days `AbsoluteSessionLifetime`; otherwise startup validation fails.

## Registration with email verification

Public registration uses a verification workflow instead of issuing an access token immediately. This is a major-version API change: `IUserAccountService.RegisterAsync` has been replaced by `IRegistrationService<TUser, TKey>`.

### Configure the workflow

Call `AddVerificationServices` when configuring RuntimeApps Authentication. Register a persistent implementation of `IVerificationRequestStore<TKey>` and a delivery implementation of `IVerificationSender<TUser, TKey>`. The EF integration provides a relational store:

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddVerificationServices(options => {
        options.CodeLength = 6;
        options.CodeLifetime = TimeSpan.FromMinutes(10);
        options.MaximumFailedAttempts = 5;
        options.ResendCooldown = TimeSpan.FromSeconds(60);
        options.MaximumSendsPerHour = 5;
        options.RequireEmailVerificationForExternalLogins = false;
    })
    .AddEfStores<ApplicationDbContext, IdentityUser<int>, IdentityRole<int>, int>();

// In ApplicationDbContext.OnModelCreating:
modelBuilder.AddVerificationRequestEntity<int>();

builder.Services.AddVerificationRequestStore<ApplicationDbContext, int>();
```

The DbContext must use a relational provider. Verification state changes and destination-level rate limits rely on atomic relational operations; EF InMemory is not supported. Add a migration after adding the verification entities. The basic sample uses SQLite because it is relational and supports the required transactions and conditional updates.

The library deliberately does not include an email/SMS delivery implementation. Each application must implement `IVerificationSender<TUser, TKey>` and register it in DI. The [email verification sample](./Samples/RuntimeApps.Authentication.Sample.EmailVerification/) contains a MailKit SMTP implementation that you can use as a starting point (the other samples print messages to the console so they run without a mail server):

```cs
builder.Services.Configure<SmtpVerificationOptions>(
    configuration.GetSection(SmtpVerificationOptions.SectionName));
builder.Services.AddScoped<IVerificationSender<IdentityUser<int>, int>,
    MailKitVerificationSender<IdentityUser<int>, int>>();
```

Keep SMTP credentials in user secrets, environment variables, or a secret manager. Persist and share the ASP.NET Core Data Protection key ring across application instances. The sample uses `EnsureCreated` only to create its local development database without checked-in migration files; `EnsureCreated` does not apply or update migrations. Production applications should create and apply EF Core migrations as part of deployment.

### Registration endpoints

| Method | Endpoint | Purpose |
| --- | --- | --- |
| POST | `/register` | Create or recover a pending account and send a verification code |
| POST | `/register/verify` | Verify the code and receive an authentication token |
| POST | `/register/resend` | Send a replacement code; the previous code becomes invalid |

The API returns an opaque, cryptographically random verification handle. Only its SHA-256 lookup hash is stored; the database request ID is never exposed. The code is protected using ASP.NET Core Data Protection and bound to the user, request, purpose, channel, and destination.

Default limits are six numeric digits, ten-minute lifetime, five failed attempts, a 60-second resend cooldown, and five sends per destination/purpose/channel per hour. A successful verification is single-use. A resend rotates the code. The EF store uses relational transactions and conditional updates for concurrent operations.

Repeating registration recovers an existing pending account if the client lost its handle. The existing account is reused unchanged: registration does not update its username, phone number, email, password, or any custom properties. If the user needs to change account information, provide a separate authenticated account-management flow or a dedicated recovery process.

Confirmed accounts are never modified or registered again; the API returns the same generic response to prevent account enumeration.

### Administrator provisioning

Map `MapAdminUserApi<TUser, TUserDto, TKey>()` separately from public registration. By default, the endpoint requires the `Administrator` role. Alternatively, pass a named authorization policy. It creates an already-confirmed user, returns the user DTO, and does not issue an authentication token. When [two-factor authentication](#two-factor-authentication) is registered, it also maps the administrator two-factor reset, and it maps `DELETE admin/users/{userId}/sessions`, which ends every session of a user (see [Ending sessions](#ending-sessions)).

### External login policy

External provider login does not require a second email challenge by default. Set `RequireEmailVerificationForExternalLogins = true` to require email verification before issuing an application token when the provider email is not trusted.

#### Email trust

Whether a provider's email claim is trusted decides two things: whether an existing local account with that email may be linked to the external identity, and whether a newly created account starts with a confirmed email. Each provider has an `EmailTrust` option:

| Mode | Meaning |
| --- | --- |
| `Verified` | Trust only emails the provider asserts as verified. For Google this also requires a Gmail/Googlemail address, or an address in the token's signed hosted-domain claim. |
| `Always` | Trust any non-empty email claim from the provider. |
| `Never` | Never trust the provider's email claim. |

| Provider | Default | Notes |
| --- | --- | --- |
| Google | `Verified` | Verified Gmail addresses and verified Workspace addresses that match the hosted domain. |
| Facebook | `Always` | Chosen so users are not blocked. Set `Never` if your application should not rely on Facebook's email claim. |
| Microsoft | `Never` | Microsoft email claims are mutable and are not proof of mailbox ownership, especially with the multi-tenant `common` endpoint. Enable `Always` only if you restrict sign-in to tenants you control and accept this risk. |

```cs
.AddMicrosoftExternalLogin(builder.Configuration, option => option.EmailTrust = ExternalLoginEmailTrustMode.Never)
```

```json
"Authentication": { "ExternalLogin": { "Facebook": { "EmailTrust": "Never" } } }
```

Custom `IExternalLoginProvider<TUser>` implementations keep the `Verified` behavior and are never trusted by the default policy; replace `IExternalLoginEmailTrustPolicy<TUser>` to decide for them.

#### How an external login resolves to an account

1. If the external identity (provider and subject) is already linked, that account signs in.
2. Otherwise, if the email is trusted and an account with that email exists, the identity is linked to it. If that account's email was **never confirmed**, the account is first neutralized: its password is removed and its refresh tokens are revoked, then the login is linked and the email is marked confirmed. This prevents someone who registered an address they do not own from keeping access through the password they set.
3. Otherwise a new account is created. An email that is not trusted is ignored: it is not used for lookup and is not stored, so the outcome does not reveal whether that email belongs to an account. The user name falls back to `PROVIDER_subject` (the trusted email is still used as the user name when there is one).

Failures return the same generic response and never reveal whether an account exists. If creating the account succeeds but linking the login fails, the new account is removed again; the removal is guarded by Identity's concurrency stamp, so an account that something else has modified is left in place.

#### Managing linked logins

`MapAccountManagementApi` also maps these authenticated endpoints when an external provider is registered:

| Route | Purpose |
| --- | --- |
| `GET logins` | Lists the providers linked to the current account (provider names only). |
| `POST logins/link` | Links an identity: `{ "provider", "token", "currentPassword" }` or `{ "provider", "token", "reauthenticationProvider", "reauthenticationToken" }`. |
| `POST logins/unlink` | Unlinks a provider: `{ "provider" }`. |

Linking requires fresh proof of control of the account: the current password (failures count toward lockout), or a fresh token from a provider that is already linked to the same account. The provider's email does not need to match the account email and is never copied onto it. An account can hold one identity per provider, and an identity that belongs to another account cannot be linked (409). Unlinking is refused with 409 when it would remove the last usable way to sign in, and revokes the account's refresh tokens. A password and linked providers can be used together; `POST password` is unchanged. Status codes: 400 invalid request, 401 not authenticated, 403 re-authentication failed, 409 conflict.

Custom `IUserPasswordManager<TUser>` implementations get a default `HasPasswordAsync` that returns `false`, so existing implementations still compile. Until you implement it, unlinking is refused and password re-authentication is rejected (fail closed).

#### Limits

ASP.NET Core Identity saves each manager call separately and this library adds no cross-store transaction. Multi-step operations are ordered so that a failure at any step leaves the account safe, and operations that can race are re-checked afterwards and undone. A process crash between two steps cannot be repaired automatically: for example, after the password of an unconfirmed account has been removed but before the login is linked, the account is left without a password and retrying the same trusted login completes the link. No schema change or migration is required.

#### Upgrade notes

- Facebook emails are now trusted by default (`Always`). To keep the previous behavior set `EmailTrust = ExternalLoginEmailTrustMode.Never`.
- Microsoft emails stay untrusted by default; set `EmailTrust` explicitly to opt in.
- An untrusted email no longer causes a login to be rejected: a new account is created without that email. Applications that need a verified email should keep `RequireEmailVerificationForExternalLogins = true`.
- A trusted login that matches an existing unconfirmed account now removes that account's password.
- `UserAccountService` keeps its existing constructors; `IExternalLoginService<TUser>` is optional and composed automatically when it is not registered.

### Migration note

This is a breaking major-version change. Remove calls to the old immediate-token registration API and use the verification endpoints. Applications must add the verification entities to their relational DbContext and create a migration, configure a persistent request store and sender, and review administrator authorization policy. No production in-memory verification store is provided.


## Two-factor authentication

Two-factor authentication (2FA) is optional. Without `AddTwoFactor`, no two-factor services or endpoints exist and login behaves exactly as before. With it, a user who turns 2FA on must answer a second step after the password step. The first built-in method is an authenticator app (TOTP). Email and other code-delivery methods are added by your application. See the [two-factor sample](./Samples/RuntimeApps.Authentication.Sample.TwoFactor/) for a complete setup with curl examples.

### Enable it

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddEfStores<ApplicationDbContext, IdentityUser<int>, IdentityRole<int>, int>()
    // Binds Authentication:TwoFactor. Issuer is required: it is the name shown in authenticator apps.
    .AddTwoFactor(builder.Configuration, options => options.Issuer = "My application");

// Persistent store for login challenges and the used-code ledger.
builder.Services.AddTwoFactorChallengeStore<ApplicationDbContext, int>();
// Cleanup is scheduled by your application, never by the library (see the sample's TwoFactorCleanupWorker).
```

Add the tables to your `DbContext` with `modelBuilder.AddTwoFactorChallengeEntity<int>()`. The EF store needs a relational provider (the EF Core in-memory provider is not supported), because its operations are atomic conditional updates. No in-memory production store is provided.

The endpoints appear inside the Map calls you already use; there is nothing extra to map:

| Method | Endpoint | Mapped by | Purpose |
| --- | --- | --- | --- |
| POST | `login` | `MapAuthenticationApi` | Returns `202` with a `twoFactorChallenge` and the user's methods instead of a token when 2FA is on |
| POST | `login/two-factor` | `MapAuthenticationApi` | Completes the login with `{ challenge, method, code }` |
| POST | `login/two-factor/send` | `MapAuthenticationApi` | Delivers a code for a delivery method with `{ challenge, method }` |
| GET | `two-factor` | `MapAccountManagementApi` | Status of the signed-in account (no secrets) |
| POST | `two-factor/methods/{method}/setup` | `MapAccountManagementApi` | Starts enrolling a method |
| POST | `two-factor/methods/{method}/confirm` | `MapAccountManagementApi` | Confirms with a code and turns 2FA on |
| POST | `two-factor/disable` | `MapAccountManagementApi` | Turns 2FA off |
| DELETE | `admin/users/{userId}/two-factor` | `MapAdminUserApi` | Administrator reset |

The account endpoints require an authenticated user. `login/two-factor` and `login/two-factor/send` are anonymous: the challenge handle from the password step is the only capability.

Status codes:

| Endpoint | Success | Failures |
| --- | --- | --- |
| `login` | `200`, or `202` when a second step is needed | `400`, `401` |
| `login/two-factor` | `200` | `400` missing fields, `401` for every other failure, `429` |
| `login/two-factor/send` | `204` | `400`, `401`, `429` with `Retry-After` |
| `two-factor` | `200` | `401` |
| `setup`, `confirm`, `disable` | `200` | `400`, `401`, `403`, `409`, `423`, `429` |
| `DELETE admin/users/{userId}/two-factor` | `204` | `401`, `403`, `404` |

A wrong code, an expired or used challenge, an unknown method, an unenrolled method and an ineligible account are all the same `401` with code `authentication_failed`, so the endpoints do not reveal which part was wrong.

### Setup rules

- Setup always requires re-authentication: the current password, or a fresh token from an already linked external provider.
- While 2FA is off, setup of the authenticator method returns the shared key and an `otpauth://` URI (responses are `no-store`). Confirming with a code from the app turns 2FA on.
- While 2FA is on, only delivery methods (such as email) can be added, and only with a current code from a method the user already has (`currentMethod`, `currentCode`). The authenticator stays `409` while enabled.
- Turning 2FA off needs re-authentication and a current code from an enrolled method.
- A confirmed email address alone never enrolls a user in the email method: enrollment is a separate, confirmed step.

### Administrator reset

`MapAdminUserApi` also maps `DELETE admin/users/{userId}/two-factor` when `AddTwoFactor` is registered. It turns 2FA off, clears every method's enrollment and revokes the user's refresh tokens. It uses the same authorization as the rest of the admin group (the `Administrator` role, or the named policy you pass). To leave it out, pass `mapTwoFactorReset: false`. To protect it with a different policy, call `MapAdminTwoFactorApi<TUser>("YourPolicy")` on its own.

### Delivery methods (email, SMS)

Derive from `CodeDeliveryTwoFactorMethod<TUser>`. The base class owns enrollment, code checking, attempt counting, replay protection and send throttling. You supply four things: a `Name`, the Identity `TokenProvider` that generates the codes, whether the user's destination is confirmed, and the delivery itself.

```cs
public sealed class EmailTwoFactorMethod(IUserTwoFactorManager<IdentityUser<int>> twoFactor,
    IUserTokenManager<IdentityUser<int>> tokens, IMyMailSender mail)
    : CodeDeliveryTwoFactorMethod<IdentityUser<int>>(twoFactor, tokens) {
    public override string Name => "email";
    public override string TokenProvider => TokenOptions.DefaultEmailProvider;
    protected override Task<bool> IsDestinationConfirmedAsync(IdentityUser<int> user, CancellationToken ct) =>
        Task.FromResult(user.EmailConfirmed && !string.IsNullOrWhiteSpace(user.Email));
    protected override Task DeliverAsync(IdentityUser<int> user, string code, CancellationToken ct) =>
        mail.SendAsync(user.Email, $"Your sign-in code is {code}", ct);   // never log the code
}

// Registration
.AddTwoFactorMethod<EmailTwoFactorMethod, EmailTokenProvider<IdentityUser<int>>>(TokenOptions.DefaultEmailProvider)
```

Codes come from the Identity token provider and are not stored. The stock email and phone providers use three-minute steps with two steps of tolerance, so a code can be accepted for up to about nine minutes; sending again inside the same window produces the same code. `AddTwoFactorMethod<TMethod, TProvider>(name)` registers the method and its provider together; the name must equal the method's `TokenProvider`, and it never replaces a provider already registered under that name (for example by `AddDefaultTokenProviders()`, after which plain `AddTwoFactorMethod<TMethod>()` is enough). `CodeValidity` (default 9 minutes) must not exceed `UsedCodeRetention`, and the provider must be registered; startup fails otherwise. Method names must match `^[a-z][a-z0-9_-]{0,31}$` and be unique; startup fails otherwise. Other kinds of methods can implement `ITwoFactorMethod<TUser>` directly.

### Options

Bound from `Authentication:TwoFactor`. Values outside the allowed range fail startup validation:

| Option | Default | Meaning |
| --- | --- | --- |
| `Issuer` | required | Application name shown in authenticator apps; must not contain `:` |
| `ChallengeLifetime` | 5 minutes | How long a login challenge stays valid after the password step (30 seconds to 15 minutes) |
| `MaxAttemptsPerChallenge` | 5 | Wrong codes accepted per challenge before it is invalidated (1 to 10) |
| `MaxPendingChallengesPerUser` | 5 | Open challenges per user; the oldest is superseded |
| `UsedCodeRetention` | 10 minutes | How long an accepted code is remembered to reject replay (3 minutes to 1 day) |
| `CleanupRetention` | 1 hour | How long after expiry a challenge row is kept |
| `CleanupBatchSize` | 1000 | Rows deleted per cleanup call (1 to 10000) |
| `NoEnrolledMethodBehavior` | `RequireTwoFactor` | See below |
| `ExternalLoginPolicy` | `RequireWhenEnabled` | See below |
| `MaxSendsPerChallenge` | 3 | Code deliveries one challenge can trigger (1 to 10) |
| `SendCooldown` | 30 seconds | Minimum time between deliveries for one challenge (5 seconds to 10 minutes) |
| `UserSendCooldown` | 10 seconds | Minimum time between deliveries for one user across challenges (0 turns it off) |

**`NoEnrolledMethodBehavior`:** what login does when a user's 2FA flag is on but no method is enrolled. `RequireTwoFactor` (default) fails closed: login returns the second-step response with an empty method list and the user cannot sign in until an administrator resets 2FA. `AllowSignIn` signs the user in with the password alone, which weakens 2FA for every such account.

**`ExternalLoginPolicy`:** `RequireWhenEnabled` (default) makes a user with 2FA also answer the local second step after an external login. `TrustProvider` skips it, so anyone who controls the provider account can sign in without the local second factor. The external-login email trust settings described above are separate.

### Cleanup

Cleanup removes expired challenges and used-code records past their retention. Run `ITwoFactorCleanupService<TKey>.CleanupAsync` on a schedule and repeat while a call deletes `CleanupBatchSize` rows. The [sample worker](./Samples/RuntimeApps.Authentication.Sample.TwoFactor/TwoFactorCleanupWorker.cs) shows the loop. Running it on several instances is safe.

### Migration impact

Calling `AddTwoFactorChallengeEntity<TKey>()` adds two tables, so create a migration (`dotnet ef migrations add <Name>`). Existing tables are not changed.

| Table | Purpose |
| --- | --- |
| `AuthenticationTwoFactorChallenges` | One row per login challenge. Only a hash of the handle is stored. Unique index on `HandleHash`. |
| `AuthenticationTwoFactorUsedCodes` | Used-code ledger for replay protection. Unique index on `UserId`, `Method`, `CodeHash`. |

As elsewhere, dates are stored as `bigint` with `DateTimeOffsetToBinaryConverter`, and `UserId` has no foreign key to your users table. Authenticator keys and the email enrollment marker live in Identity's own user-token table, so they need no schema change.

### Security notes

- **Defaults are fail-closed.** A user with 2FA on and no enrolled method cannot sign in (`RequireTwoFactor`), and an external login still needs the local second step (`RequireWhenEnabled`). Both settings are a weakening if you change them.
- **Sessions are not revoked by self-service changes.** Turning 2FA on or off does not revoke JWTs or refresh tokens, and the library does not add security-stamp validation to cookie or JWT sessions. Identity normally rotates the security stamp when 2FA is turned on or off or the authenticator key changes, so codes and tokens tied to the stamp (email codes, password-reset link tokens) stop working at that point. If you need existing sessions to end, validate the stamp in your cookie setup or revoke refresh tokens yourself. The administrator reset does revoke refresh tokens.
- **Request limiting is opt-in and per process.** The library throttles these endpoints only when you enable [rate limiting](#rate-limiting-and-brute-force-protection): `login/two-factor` and `login/two-factor/send` under `auth-two-factor-login` and `auth-two-factor-send` (per client address and per challenge), and the setup, confirm and disable endpoints under `auth-two-factor-management` (per client address and per account). Without it, only the per-challenge attempt limit, the send limits and the user's lockout apply, and they are stored, so they hold across instances. The built-in limiter counts in memory, so with several instances each one counts separately.
- **Someone with the password can trigger sends.** The first step proves the password, so an attacker who knows it can make the server deliver codes to the user, limited by `MaxSendsPerChallenge`, `SendCooldown`, `UserSendCooldown` and, when enabled, the rate limiter.
- **Adding a delivery method repeats no second step at confirm.** The extra check happens at setup (password plus a current code). Guessing the confirm code is limited by the rate limiter (when enabled) and the user's lockout.
- **`TrustProvider` removes the local second factor for external logins.** Use it only when you trust the provider's own account security.
- **The used-code ledger stores only a hash.** The default `ITwoFactorCodeHasher` is SHA-256 over the user, method and code. Register your own implementation before `AddTwoFactor` (for example a keyed hash); it must be deterministic and return at most 64 characters. Short-lived entries are removed by cleanup.
- **Never log codes.** Delivery methods receive the plain code, so keep it out of logs and traces.
- **Retention must cover the code lifetime.** `UsedCodeRetention` has to be at least the longest time a code is accepted (nine minutes for the stock email and phone providers). Startup fails when it is shorter than a registered delivery method's `CodeValidity`.

### Upgrade notes

- Without `AddTwoFactor` nothing changes: no new services, endpoints, tables or options are required.
- `IdentityUserDto<TKey>.TwoFactorEnabled` is only informational. Turning 2FA on or off must go through the two-factor endpoints so the enrollment markers and the flag stay consistent.
- If you enable it, add the challenge entity and a migration, register the store, and schedule cleanup. Applications that expose `MapAdminUserApi` get the reset endpoint automatically; pass `mapTwoFactorReset: false` if you do not want it.

## Optional forgot-password API

Password recovery is an optional feature. It reuses the verification-request store, protected verifier, sender, expiration, send limits, and one-time request consumption. It is mapped independently with \`MapPasswordRecoveryApi<TUser, TKey>()\` when you want to expose it.

Register the feature after \`AddVerificationServices()\`:

\`\`\`cs
.AddVerificationServices()
.AddForgotPassword(options => {
    options.Method = ForgotPasswordMethod.VerificationCode;
    // For link mode instead:
    // options.Method = ForgotPasswordMethod.Link;
    // options.FrontendResetUrl = "https://frontend.example.com/reset-password";
})
\`\`\`

Register a persistent \`IVerificationRequestStore<TKey>\` and an \`IVerificationSender<TUser, TKey>\` as described in the email-verification section. Then map the endpoints independently:

\`\`\`cs
app.MapGroup("api")
    .MapPasswordRecoveryApi<IdentityUser<int>, int>();
\`\`\`

The mapped endpoints are:

| Method | Endpoint | Purpose |
| --- | --- | --- |
| POST | \`/forgot-password\` | Accepts \`{ "email": "person@example.com" }\` and sends recovery instructions |
| POST | \`/reset-password\` | Accepts \`{ "verificationHandle": "...", "credential": "...", "newPassword": "..." }\` and resets the password |

The request endpoint always returns the same generic response, including for unknown, unconfirmed, or rate-limited accounts. Recovery is sent only to an existing account with a confirmed email address. In code mode, the response includes an opaque verification handle. For unknown, unconfirmed, or rate-limited accounts, it returns a random handle that does not correspond to a stored request. In link mode, the handle is omitted from the API response and is embedded in the emailed frontend link.

In \`VerificationCode\` mode, the sender receives the numeric code generated by the configured \`IVerificationCodeGenerator\`. In \`Link\` mode, the library generates an ASP.NET Core Identity password-reset token using the configured Identity token provider; the default Data Protection provider also binds the token to the user's security stamp. The sender can create a frontend URL with `context.CreateVerificationUrl(token)`, which combines the request handle and token into a URL fragment of the form \`https://frontend.example.com/reset-password#handle=...&token=...\`. The browser opens the frontend page; the frontend extracts the fragment and submits the handle, token, and new password to the backend reset endpoint. The URL fragment is not sent in the initial HTTP request. The frontend should immediately remove the fragment from browser history and avoid exposing it to analytics or third-party scripts. Do not consume the credential on page load: email security scanners may open links automatically. The configured Identity password-reset token provider's lifetime should be at least as long as the verification lifetime; the verification request still enforces the shorter effective expiry.

The configured sender controls the actual email template and delivery. The [email verification sample](./Samples/RuntimeApps.Authentication.Sample.EmailVerification/)'s MailKit sender demonstrates both modes. Link mode requires an absolute HTTPS \`FrontendResetUrl\`.

Before consuming the recovery request, the service runs the configured Identity password validators. After successful credential verification, it uses Identity's password-reset token and \`ResetPasswordAsync\` to perform the update. If refresh-token support is registered, all refresh-token sessions for that user are revoked after a successful reset. Already-issued stateless access JWTs remain valid until expiry unless the application has a separate access-token revocation mechanism.

Enable [rate limiting](#rate-limiting-and-brute-force-protection) (or limit at the API gateway) as well as the verification store's per-destination send and failed-attempt limits. Persist and share the ASP.NET Core Data Protection key ring across instances.

## Verified email change

Changing the email address of an account is optional and opt-in: nothing maps it until you call the functions below. It reuses the verification workflow of registration and password recovery, so the codes, handles, send limits and one-time consumption behave the same way (see [verification rules](#verification-rules-for-every-purpose)).

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddVerificationServices()
    .AddEmailChange(options => {
        // Default true: starting a change needs the current password (or a fresh linked-provider token).
        // Set false to accept a valid access token or session alone. See "Re-authentication" below.
        options.RequireReauthentication = true;
    })   // after AddVerificationServices; needs a request store and a sender (see above)
    .AddEfStores<ApplicationDbContext, IdentityUser<int>, IdentityRole<int>, int>();

// The signed-in user changes their own email.
app.MapGroup("api/account").MapUpdateEmailApi<IdentityUser<int>, int>();

// An administrator sets another user's email. Closed by default to the Administrator role, or pass a named policy.
app.MapGroup("api").MapUpdateUserEmailApi<IdentityUser<int>>("EmailAdmin");
```

`AddEmailChange()` also registers Identity's Data Protection token provider as the `Default` provider (unless one is already registered), because Identity needs a token provider to change an email. Your sender receives `VerificationPurpose.EmailChange` and the new address as the destination; the sample sender shows the wording.

### Changing your own email

| Method | Endpoint | Body | Success |
| --- | --- | --- | --- |
| POST | `/email/change` | `{ "newEmail": "...", "currentPassword": "..." }` (or `reauthenticationProvider` and `reauthenticationToken` for a linked provider) | 202 with `{ "verificationHandle", "expiresAt" }` |
| POST | `/email/change/verify` | `{ "verificationHandle": "...", "code": "..." }` | 200 |
| POST | `/email/change/resend` | `{ "verificationHandle": "..." }` | 202 with the handle and the new expiry |

All three require an authenticated user (and a trusted `Origin` in cookie mode). The email is **not** changed until the code sent to the new address is accepted. Changing it needs fresh proof of control (the current password, or a fresh token of an already linked provider), checked before anything about the new address is looked up.

| Status | Meaning |
| --- | --- |
| 202 | Start or resend accepted. This is also the answer when another account already holds the address or the send limit was reached: the handle is then random and no code is sent, so the endpoint cannot be used to find which emails are registered. |
| 200 | Verified. The address is changed and confirmed. |
| 400 | Invalid or unchanged address (start), or any verification failure (verify). Verification failures are one generic validation problem: wrong, expired, reused, superseded or someone else's code are indistinguishable. |
| 401 | Not signed in. |
| 403 | Re-authentication failed (start). |
| 423 | Account locked (start). |
| 429 | Throttled; see [rate limiting](#rate-limiting-and-brute-force-protection). |

- **Re-authentication.** `EmailChangeOptions.RequireReauthentication` (default `true`) decides whether starting a change needs fresh proof. When `false`, a valid access token or cookie session is enough: the body is just `{ "newEmail": "..." }`, any password in it is ignored, and the 403 `ReauthenticationRequired` answer cannot happen. The new address still has to be verified with a code, and a locked account is still refused. Turning it off is a trade-off: anyone holding a stolen token who also controls an inbox can move the account to it and then use password recovery to take it over. Keep it on unless your accounts have no password or linked provider to prove control with.
- **Same user only.** The request must be verified by the account that started it. A code that reaches another session is rejected without consuming the owner's request.
- **One change at a time.** Starting a new change, or completing one, cancels the user's other pending changes. A change started before an administrator changed the address cannot be completed afterwards.
- **User name.** The user name follows the new address only when it was equal to the old address.
- **Resend.** A resend rotates the code and obeys the cooldown and the hourly limit. The handle is the only secret of the resend endpoint.
- **No second factor required.** Two-factor is not asked for here. With the email two-factor method, codes are delivered to the new, verified address after the change.

### Sessions after the change

Verifying the change ends **every session** of the account: refresh tokens are revoked and the security stamp is rotated, so issued cookie sessions and (with session validation on) access JWTs stop working. The client verifies with its current session and must then sign in again with the new address. Revocation runs even if the client disconnects after the address was saved.

### Changing a user's email as an administrator

`PUT admin/users/{userId}/email` with `{ "newEmail": "..." }` sets the address directly and marks it confirmed; no code is sent, because the administrator vouches for it. This is the only path where the email changes without verification, and it is separate from the self-service endpoints.

| Status | Meaning |
| --- | --- |
| 204 | Changed (also when the address is already the confirmed one; then nothing is revoked) |
| 400 | Invalid address |
| 401 / 403 | Not signed in / not an administrator |
| 404 | Unknown user |
| 409 | Another account holds the address |

It ends every session of the user and cancels their pending changes, and never returns a token or code. **Anyone who passes the role or policy can move any account, including other administrators, to an address they control and then use password recovery to take it over**, so use a dedicated policy.

### Telling the previous address

Register `IEmailChangeNotifier<TUser>` to send a message to the previous address after a change (by the user or an administrator). It is optional, the library ships no implementation (the [email verification sample](./Samples/RuntimeApps.Authentication.Sample.EmailVerification/) has a MailKit one), and it is best-effort: a failure is logged and never fails or undoes the change. Do not put a code or link in that message.

### Verification rules for every purpose

| Rule | Behavior |
| --- | --- |
| One-time | A code is consumed atomically before the purpose runs; concurrent attempts cannot both succeed. If completion then fails, the user starts again. |
| Time-limited | `VerificationOptions.CodeLifetime` (default 10 minutes). |
| Wrong codes | `MaximumFailedAttempts` (default 5) per request, then the request is unusable. |
| Resend | New code, old code invalid, `ResendCooldown` (60 s) and `MaximumSendsPerHour` (5) per destination, purpose and channel. |
| Failures | Registration, password recovery and email change report an unusable request the same way (`VerificationRequestUnavailable`, `InvalidVerificationCode`, `VerificationRateLimited`); the HTTP layer maps them to the generic errors documented per feature. |

Purposes are completed by `IVerificationPurposeHandler<TUser, TKey>` implementations (Registration, PasswordReset and EmailChange are built in). Register your own after `AddVerificationServices` to add a purpose or replace a built-in one; the last registration for a purpose wins.

### Upgrade notes

- Without `AddEmailChange` nothing changes: no new endpoints, services or options.
- **No database change.** Email change uses the existing verification-request table and the existing `EmailChange` purpose, so no migration is needed.
- `IVerificationRequestStore<TKey>` has a new method, `SupersedeOtherPendingAsync`. Custom stores must implement it; the EF store already does.
- `VerificationWorkflowService` now has a single constructor, which also takes `IOptions<ForgotPasswordOptions>` and an optional list of purpose handlers. The shorter constructor without `ForgotPasswordOptions` is removed; applications that construct the service by hand must pass the options (dependency injection needs no change). Built-in handlers are used when no list is passed.
- `TwoFactorReauthenticator` now derives from the shared `Reauthenticator<TUser>`, and `TwoFactorReauthenticationModel` derives from `ReauthenticationModel`. Existing two-factor registrations, models and mocks keep working.
- If your `IVerificationSender` switches on the purpose, add wording for `EmailChange`.

## Authentication events and security observability

The library can tell your application what happened: a login succeeded or was refused, a refresh token was reused, sessions were ended, a password, email, role or two-factor setting changed. Events are **optional**. Without the two calls below the library publishes nothing and does no extra work.

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    // Optional options; AddAuthenticationEventSink registers the publisher too.
    .AddAuthenticationEvents(builder.Configuration, options => options.IncludeClientAddress = false)
    .AddAuthenticationEventSink<StructuredLoggingEventSink>(ServiceLifetime.Singleton);
```

A sink is one small class. Register as many as you need; each receives every event.

```cs
public sealed class AuditSink(ILogger<AuditSink> logger) : IAuthenticationEventSink {
    public Task PublishAsync(AuthenticationEvent e, CancellationToken cancellationToken) {
        logger.LogInformation("{Event} {Outcome} subject={Subject} correlation={Correlation}",
            e.Name, e.Outcome, e.SubjectUserId, e.CorrelationId);
        return Task.CompletedTask;
    }
}
```

The [basic sample](./Samples/RuntimeApps.Authentication.Sample/Services/StructuredLoggingEventSink.cs) has a complete structured-logging sink. The library does not ship a logging sink of its own.

### What an event contains

Every event has `Name`, `Outcome` (`Success` or `Failure`), `EventId`, `OccurredAt` (UTC), `CorrelationId`, `SubjectUserId` (the account the event is about, as a string whatever the key type; null when no account is involved), `ActorUserId` (the signed-in account when it is not the subject, for example an administrator) and `ClientAddress` (only when `IncludeClientAddress` is on). `CorrelationId` is the trace id of the current activity, otherwise the HTTP trace identifier, so the events of one request share it.

| Event name | Published when | Event-specific fields |
| --- | --- | --- |
| `login.succeeded` | A login completes (password, external provider or second step) | `Method`, `Provider`, `SecondFactorMethod`, `SessionId` |
| `login.failed` | A login is refused | `Method`, `Reason`, `Provider`, `SecondFactorMethod`, `StatusReason` |
| `user.registered` | An account is created | `Provider` |
| `verification.started` / `.succeeded` / `.failed` | A verification code is sent, accepted or refused | `Purpose`, `Channel`, `Reason` (failed) |
| `password.changed` / `.added` / `.reset` | A password is changed, added or reset | none |
| `email.changed` | The account email changed | `Initiator` (`User` or `Administrator`) |
| `two_factor.enabled` / `.disabled` / `.method_enrolled` / `.reset` | Two-factor settings changed (reset is by an administrator) | `Method` (not for reset) |
| `external_login.linked` / `.unlinked` | An external identity was attached or removed | `Provider`, and for linked `LinkedDuringLogin`, `UnconfirmedAccountNeutralized` |
| `refresh_token.reuse_detected` | A used refresh token was presented again | `SessionId`, `FamilyRevoked` |
| `sessions.revoked` | Sessions were ended | `Scope`, `Reason`, `SessionId` |
| `account.locked_out` | A failed attempt locked the account | `LockoutEnd` |
| `account.status_denied` | The account status policy refused a refresh | `Purpose`, `Status`, `StatusReason` |
| `role.assigned` / `.removed` | A role was granted or removed | `Role` |
| `claim.added` / `.removed` | A claim was granted or removed | `ClaimType` |

The names are in `AuthenticationEventNames`, the failure reasons in `LoginFailureReasons` and the revocation reasons in `SessionRevocationReasons`. They are stable constants, so alerts and dashboards can rely on them.

### What an event never contains

An event never holds a password, token, verification code or handle, authenticator secret, recovery code, email address, user name or any other text a client sent. It holds ids, enums, fixed reason constants and names the server already knows (a registered provider, a role, a claim *type*). A claim's value is never published. A login for a user name that does not exist reports `unknown_user` with no subject and without the name that was typed. Do not add secrets in your own sink or in events you derive yourself.

An event also does not reveal more than the response did. The failure reason separates a wrong password from a locked account for **your** logs; the HTTP response to the client is unchanged and still generic.

### Delivery is best-effort

- Events are published **after** the change is saved. A refused or failed operation publishes its failure event, not a success.
- Every sink runs at the same time for each event, inside one time limit (`SinkTimeout`, default 2 seconds, at most 1 minute). A sink that throws, or does not finish in time, is logged and counted, and the response to the caller does not change. The sink's cancellation token is cancelled when the limit passes.
- The library cannot guarantee that an event was recorded: a crash after the change and before delivery loses it. If you must never lose a record, write it in the same database transaction as the change you audit (an outbox). Events are for observability and investigation, not for that guarantee.
- Because sinks run at the same time, two sinks must not share one non-thread-safe scoped object such as a single `DbContext`. Give a sink that writes to a database its own context (for example from `IDbContextFactory`) and register it with the default scoped lifetime or as a singleton.

### Metrics

The meter `RuntimeApps.Authentication` has two counters, so a failing sink shows on a dashboard and not only in a log:

- `runtimeapps.authentication.events.published` (tag `event`)
- `runtimeapps.authentication.events.sink_failures` (tags `event`, `sink`, `reason` = `exception` or `timeout`)

With OpenTelemetry, add `.AddMeter("RuntimeApps.Authentication")`.

### Options

| Option | Default | Meaning |
| --- | --- | --- |
| `SinkTimeout` | 2 seconds | How long to wait for the sinks of one event |
| `IncludeClientAddress` | `false` | Add the client IP address to every event. An address is personal data, so turn it on only with a retention rule for audit data |

Options bind from `Authentication:Events` and are checked at startup.

### Your own events

Derive a sealed record from `AuthenticationEvent`, give it a stable lower-case name and publish it through `IAuthenticationEventPublisher`, which is scoped and never throws because of a sink. Keep to the rule above: no secrets and no free-form input.

### Custom code that issues sessions

The library tells a login event which session it issued through the scoped `AuthenticationSessionContext`. If you replace a session issuer, set `SessionId` there so `login.succeeded` can carry it. Cookie mode returns no token, so this is the only way to report the session.

### Upgrade notes

- Without `AddAuthenticationEvents` or `AddAuthenticationEventSink` nothing changes: no new services run and nothing is published.
- **No database change.**
- `ISessionRevocationService<TUser>` now requires a `reason` on its revoke and invalidate methods. Use a constant from `SessionRevocationReasons`, or your own stable string. Custom implementations and mocks of this interface must add the parameter.
- `IRefreshTokenService` has a new default interface method, `RevokeSessionAsync`, which logout uses so the event can carry the session id. Existing implementations keep compiling; override it to publish the same event.
- Several services (login, registration, verification, password reset, two-factor, email change, external login, refresh tokens) take a new optional `IAuthenticationEventPublisher` as the last constructor parameter. Dependency injection needs no change; code that constructs them by hand keeps compiling and publishes nothing.
- `RuntimeAppsUserManager.AccessFailedAsync` publishes `account.locked_out` when an attempt locks the account. A custom user manager that overrides it must call the base method to keep that event.
