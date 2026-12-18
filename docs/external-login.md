# External login

Sign in with Google, Facebook or Microsoft. The client signs the user in with the provider's own SDK, sends the resulting token to the API, and the library validates it with the provider, finds or creates the local account, and issues the normal session.

## Contents

- [Overview](#overview)
- [Requirements and dependencies](#requirements-and-dependencies)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Endpoints](#endpoints)
- [Notes for frontend developers](#notes-for-frontend-developers)
- [Configuration](#configuration)
- [Account status](#account-status)
- [Extensibility](#extensibility)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

This is **token-based** external login, built for single-page and mobile clients. There is no redirect flow on the server and no provider cookie. The client obtains an ID token or access token from the provider and posts it. That fits an API that issues [JWTs](jwt.md) or [cookie sessions](cookie-sessions.md).

| Provider | Name used in requests | Token the client sends | How it is validated |
| --- | --- | --- | --- |
| Google | `GOOGLE` | Google ID token (JWT) | Signature, issuer, expiry and **audience = your client id** (`GoogleJsonWebSignature`). |
| Facebook | `FACEBOOK` | User access token | Facebook's `debug_token` check: valid, not expired, **issued for your app id**, and the same user as `/me`. |
| Microsoft | `MICROSOFT` | ID token (JWT) | Signature from the OpenID Connect metadata, issuer per tenant, expiry and **audience = your client id**. |

Provider names are case-insensitive. A provider that is not registered answers like any other failure.

The same feature lets a signed-in user **link** and **unlink** providers, and lets other features ask for **re-authentication** with a linked provider ([Account management](account-management.md#re-authentication)).

## Requirements and dependencies

- A session mechanism ([JWT](jwt.md) or [cookie sessions](cookie-sessions.md)). A successful provider login issues the same session as a password login.
- A [user mapper](identity-integration.md) for the response, and a provider mapper (below) that turns provider data into a user.
- A client id (and secret) for each provider you enable. Create them in the provider's console.
- Optional: [two-factor](two-factor.md) (a user who has it can be asked for the second step after a provider login), [verification](verification.md) (to require email confirmation), [rate limiting](rate-limiting.md), [authentication events](authentication-events.md), [session revocation](account-status-and-session-revocation.md).

## Quick start

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddEfStores<AppDbContext, IdentityUser<int>, IdentityRole<int>, int>()
    .AddDefaultUserMapper<IdentityUserDto<int>>()
    .UseJwt(JwtBearerDefaults.AuthenticationScheme, builder.Configuration, options => { /* signing key */ })
    .AddGoogleExternalLogin(builder.Configuration, option => {
        option.Mapper = data => GoogleExternalLoginOption<IdentityUser<int>>
            .UserIdentityMapper<IdentityUser<int>, int>(data);
    });
```

```json
{
  "Authentication": {
    "ExternalLogin": {
      "Google": { "ClientId": "1234.apps.googleusercontent.com", "ClientSecret": "from-a-secret-store" }
    }
  }
}
```

`login/external` is mapped by `MapAuthenticationApi` when at least one provider is registered:

```cs
app.MapGroup("api").MapAuthenticationApi<IdentityUser<int>, IdentityUserDto<int>, int>();
```

```http
POST /api/login/external
Content-Type: application/json

{ "provider": "GOOGLE", "token": "<Google ID token>" }

200 OK        { "data": { ...user... }, "meta": { "accessToken": "...", ... } }
```

Each provider has two forms of registration:

| Overload | Behavior |
| --- | --- |
| `AddGoogleExternalLogin(Action<GoogleExternalLoginOption<TUser>> configure)` | Code only. |
| `AddGoogleExternalLogin(IConfiguration, Action<...> configure = null)` | Binds `Authentication:ExternalLogin:Google`, then runs `configure`. |

The same pair exists for `AddFacebookExternalLogin` (section `...:Facebook`) and `AddMicrosoftExternalLogin` (section `...:Microsoft`). The [basic sample](../Samples/RuntimeApps.Authentication.Sample/) registers all three.

## How it works

**Login** (`IExternalLoginService.ResolveLoginAsync`, called by the account service)

1. Finds the provider by name and validates the token with it. A provider result holds a **provider subject** (the stable user id at the provider), an email and a mapped user. Any validation failure ends here with the one generic failure.
2. If a local account is already **linked to that subject**, it is the account. Nothing else is consulted, and the email in the token is ignored.
3. Otherwise the **email trust policy** decides whether the provider's email may be used (see [Email trust](#email-trust)). An untrusted email is neither used to find an account nor stored, so the outcome cannot reveal whether it belongs to someone.
4. If email verification is required (`RequireEmailVerificationForExternalLogins`) and the email is not trusted, the login fails.
5. A **trusted** email that matches an existing account **links** the provider to that account.
   - If the existing account's email is **not confirmed**, the account is first neutralized: its **password is removed**, its sessions are ended, and then the identity is linked and the email marked confirmed. The registration may have been made by someone who does not own the mailbox, and that person may know the password.
6. Otherwise a **new account** is created from the mapped user, confirmed only if the email is trusted, with the provider login attached. If attaching fails, the new account is removed again.
7. The [account status policy](account-status-and-session-revocation.md) is asked with the purpose `ExternalLogin`.
8. If `RequireEmailVerificationForExternalLogins` is on and the account's email is still unconfirmed, a registration [verification](verification.md) code is sent to it and **no session is issued**. The response is `200` with `meta.verificationRequired = true`, a `verificationHandle` and `verificationExpiresAt`. The client finishes with [`POST register/verify`](registration.md#post-registerverify).
9. If the user has [two-factor](two-factor.md) on and `ExternalLoginPolicy` is `RequireWhenEnabled` (the default), the answer is `202` with a challenge. Otherwise the session is issued.

**Link** (`LinkAsync`, `POST logins/link`). The signed-in user proves ownership of the account (current password, or a fresh token from a provider that is **already linked**), then sends the new provider and token. Only the validated provider subject is used. The provider's email is neither required to match nor copied onto the account. One identity per provider per account. A concurrent double link of two identities for one provider is detected and undone.

**Unlink** (`UnlinkAsync`, `POST logins/unlink`). Refuses to remove the **last usable authentication method** (`409`). A usable method is a password, or a linked login whose provider is still registered. After the removal it re-checks, so two concurrent unlinks cannot leave the account without a way in, and it then ends every session of the account.

**List** (`GET logins`). The provider names only. Subject ids are never returned.

### Email trust

`ExternalLoginEmailTrustMode`, set per provider (`EmailTrust`):

| Mode | Meaning |
| --- | --- |
| `Verified` | Trust only an email the provider asserts is verified. For Google, additionally require a `gmail.com` or `googlemail.com` address, or an address in the token's hosted domain (Google Workspace). Providers that do not assert verification are never trusted in this mode. |
| `Always` | Trust any non-empty email claim. Only if the provider guarantees mailbox ownership. |
| `Never` | Never trust the email. |

Defaults: **Google `Verified`**, **Facebook `Always`**, **Microsoft `Never`**.

A custom provider has no option class that sets a default. The `EmailTrustMode` of its result is `Verified` unless the provider sets it, and `Verified` never trusts a provider other than Google. See [Custom providers](#custom-providers).

What "trusted" buys:

- it can link the provider to an existing account with that email;
- it creates a **confirmed** account.

An untrusted email still lets a **new** account be created, but the account is created with no email, and a generated user name (`<PROVIDER>_<subject>`).

## Endpoints

### `POST login/external` (anonymous)

Mapped by `MapAuthenticationApi` when a provider is registered. In cookie mode it checks the request origin. Body (`ExternalAuthModel`): `{ "provider": "...", "token": "..." }`, both required.

| Status | Meaning |
| --- | --- |
| `200` | Signed in. Body is `Result<UserDto, Token>`, as for password login. |
| `200` with `meta.verificationRequired` | Only when `RequireEmailVerificationForExternalLogins` is on and the email is unconfirmed. There is no token in `meta`. A code was sent and `meta` holds `verificationHandle` and `verificationExpiresAt`. |
| `202` | The provider login passed, and a second step is required. Body holds `twoFactorChallenge`, `expiresAt` and `methods`. Continue with [`POST login/two-factor`](two-factor.md#endpoints). |
| `400` | Provider or token missing. |
| `401` | `external_authentication_failed`. The same for an unknown provider, an invalid or expired token, an unresolvable account, a refused account and a locked-out account. |
| `429` | Rate limit policy `ExternalLogin` (per client address). |

### Account endpoints (signed-in user)

Mapped by `MapAccountManagementApi` when a provider is registered. See [Account management](account-management.md#external-logins-and-two-factor).

| Method and path | Purpose | Notes |
| --- | --- | --- |
| `GET logins` | Linked providers. | `200` with `[{ "provider": "GOOGLE" }]`. |
| `POST logins/link` | Link a provider. | Body `LinkExternalLoginModel`: `provider`, `token`, and `currentPassword` **or** `reauthenticationProvider` + `reauthenticationToken`. `200`, `400`, `401`, `403` (`ReauthenticationRequired`), `409` (`ExternalLoginConflict`: already linked, or the identity belongs to another account), `429` (policy `LinkExternalLogin`). |
| `POST logins/unlink` | Remove a provider. | Body `{ "provider": "..." }`. `200`, `400` (`ExternalLoginNotLinked`), `409` (`LastAuthenticationMethod`, `ExternalLoginAmbiguous`). Ends all sessions on success. |

## Notes for frontend developers

- **Use each provider's own SDK** to get the token, then call `login/external`. Send the **ID token** for Google and Microsoft, and the **access token** for Facebook. The `audience` or `app id` in the token must be the client id you configured on the server, so the same app registration is used on both sides.
- Treat **any** `401 external_authentication_failed` as "sign-in with the provider failed". There is no reason in the response. Common causes: wrong client id, expired token, a token from another app, a provider that is not enabled, a disabled account.
- A **`200` whose `meta.verificationRequired` is `true`** is not a sign-in. Do not store a token. Show the code screen and finish with `register/verify` using the handle. Only applications that set `RequireEmailVerificationForExternalLogins` see it. Check for it **before** you treat any `200` as signed in.
- A **`202`** means the user has two-factor on. Show the second step and finish with `login/two-factor`. See [Two-factor authentication](two-factor.md).
- The first login **creates the account**. If the provider email is not trusted (the Microsoft default), the account has no email. Ask the user for one afterwards if your application needs it, and have them confirm it ([Email change](email-change.md)).
- A first login with a **trusted email that already has an account** signs the user in to that existing account and links the provider. If the old account was unconfirmed, its **password stops working** (it was removed). Tell users that they can use "Forgot password" or the provider.
- **Link and unlink** need fresh proof. Ask for the password, or, for a user without one, for a fresh sign-in with an already-linked provider, and send that token as `reauthenticationToken`.
- A provider-only user cannot unlink the provider (`409 LastAuthenticationMethod`). Offer "Set a password" first ([Account management](account-management.md)).
- After unlinking, the session you hold is over. Treat `200` as a sign-out.
- Cookie mode: call from your own origin so that the [origin check](cookie-sessions.md) passes.

## Configuration

Options per provider (bound from `Authentication:ExternalLogin:<Provider>`):

| Option | Default | Effect |
| --- | --- | --- |
| `ClientId` | none | Required. The audience of accepted tokens. For Facebook it must be the numeric app id. |
| `ClientSecret` | none | Required by the options validation for **every** provider, though Google validation does not use it. Facebook uses it to ask Facebook about the token. Keep it in a secret store. |
| `EmailTrust` | Google `Verified`, Facebook `Always`, Microsoft `Never` | See [Email trust](#email-trust). |
| `Mapper` | creates an empty user | Turns provider data into your user. Each option class has a ready-made `UserIdentityMapper<TIdentityUser, TKey>` that copies the email into `Email` and `UserName`. |

Facebook only:

| Option | Default | Effect |
| --- | --- | --- |
| `GraphApiVersion` | `v27.0` | Version in the Graph URL. Must look like `vNN.0`. |
| `AccessTokenUrl`, `DebugTokenUrl` | Facebook's graph URLs | Change only for a test double. |

Microsoft only:

| Option | Default | Effect |
| --- | --- | --- |
| `IssuerEndpoint` | `https://login.microsoftonline.com/common/v2.0/` | Where to read the OpenID Connect metadata. The default accepts any tenant, so see the security note on multi-tenant tokens. |
| `ConfigurationAddress` | `/.well-known/openid-configuration` | Path of the metadata document. |

The application **refuses to start** if `ClientId` or `ClientSecret` is empty for a registered provider.

Related settings elsewhere:

| Setting | Effect |
| --- | --- |
| `VerificationOptions.RequireEmailVerificationForExternalLogins` (default `false`) | Requires email verification before a provider login completes, and rejects untrusted emails. See [Verification](verification.md#configuration). |
| `TwoFactorOptions.ExternalLoginPolicy` (default `RequireWhenEnabled`) | Whether a provider login still asks users with two-factor for the second step. See [Two-factor authentication](two-factor.md#configuration). |

## Account status

Resolving a provider identity asks the [account status policy](account-status-and-session-revocation.md) with the purpose `ExternalLogin`. For this purpose the default policy **skips the email-confirmed rule**, because the email gate above decides it. A refusal is answered with the same `401` as any other failure and publishes `LoginFailed` with the reason `account_denied`.

## Extensibility

| Interface | What it does | Default |
| --- | --- | --- |
| `IExternalLoginProvider<TUser>` | Validates a token for one provider. `Provider` is the name used in requests. Return `null` for anything invalid. | Google, Facebook, Microsoft. |
| `IExternalLoginEmailTrustPolicy<TUser>` | Decides whether the provider's email may be trusted. | `DefaultExternalLoginEmailTrustPolicy` (the modes above). |
| `IExternalLoginService<TUser>` | Resolve, link, unlink, list. Virtual methods can be overridden. | `ExternalLoginService<TUser, TKey>` |

### Custom providers

A **custom provider** (Apple, GitHub, LinkedIn, your company IdP) is a class implementing `IExternalLoginProvider<TUser>`. Register it with `AddExternalLoginProvider`. It gives the provider the same wiring as Google, Facebook and Microsoft: the provider, the email trust policy and `IExternalLoginService<TUser>`.

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddExternalLoginProvider<LinkedInProvider>();
```

If the provider reads an options class, use the overload that configures it. The library does not validate that class:

```cs
.AddExternalLoginProvider<LinkedInProvider, LinkedInOptions>(options => options.ClientId = "...");
```

Do not register the provider by hand with `TryAddEnumerable`. Without `IExternalLoginService<TUser>` the application **refuses to start**, and the message names the missing service. The service is what the link, unlink and list endpoints need, and it is what applies the email trust policy.

**A custom provider must set `EmailTrustMode` on the `ExternalLoginProviderResult` it returns.** The default mode, `Verified`, trusts Google only, so for any other provider the email is ignored. It is never used to find an account, and a user who already has an account with that email gets a second account named `<PROVIDER>_<subject>` without an email. Nothing is logged or returned when that happens. Choose one of:

| `EmailTrustMode` | Use it when |
| --- | --- |
| `Always` | The provider asserts that the email is verified, and your provider code checked that assertion in the validated token (for example the `email_verified` claim). Then the email is trusted, and it links the identity to the account with that address. |
| `Never` | The provider does not verify emails, or you are not sure. The email is never trusted, so the identity never links to an existing account by email, and a new account is created without an email. |
| A custom policy | You need another rule. Register your own `IExternalLoginEmailTrustPolicy<TUser>` **before** `AddExternalLoginProvider`, which keeps a policy that is already registered. |

Set `Always` only when the provider proves mailbox ownership. If it does not, whoever can claim an address at the provider can sign in to the local account with that address. A provider that only sometimes verifies the email should return `Always` when the claim says verified and `Never` otherwise.

Take care that the provider:

- validates the **signature**, the **issuer**, the **expiry** and the **audience** (your client id);
- returns the provider's **stable subject id** in `LoginInfo.ProviderKey` (for OpenID Connect, the `sub` claim), and its own name in `LoginInfo.LoginProvider`. Never use an access token, an ID token or any value that changes between logins as the key. The key is how the local account is found on every later login. A key that changes never matches, so each login either creates another account (`Never`) or adds another login to the account (`Always`);
- sets `EmailVerified` honestly, and never sets it from an unverified claim;
- never logs the token.

## Security notes

- **A custom provider decides its own email trust.** Registering it does not make its email trusted. It sets `EmailTrustMode` itself, and `Always` on a provider that does not verify emails allows account takeover. See [Custom providers](#custom-providers).
- **Audience checks are the core defense.** A token issued for another app must not log in here. Google, Microsoft and Facebook providers check it against `ClientId`. A custom provider must too.
- **Account linking by email is the main risk.** A trusted email links a provider to an existing local account. A wrong trust decision gives account takeover: if a provider lets someone claim an address they do not own, they can sign in to that address's account. That is why Microsoft defaults to `Never` (email claims are mutable and are not proof of mailbox ownership, especially with the multi-tenant endpoint) and why Google needs a verified Gmail or Workspace address.
- **Facebook defaults to `Always`.** The code comment says it is "trusted by default so users are not blocked". Facebook does not assert verification in the response the library reads. If you cannot accept that Facebook's email claim proves mailbox ownership, set `EmailTrust = Never`. Then a Facebook login never links to an existing account by email, and creates an account with no email.
- **Neutralizing an unconfirmed account.** An unconfirmed local account that is linked by a trusted provider email has its password removed and its sessions ended first. This closes the "pre-registration" attack for provider logins. Registration by password closes the same attack differently: each new registration replaces the pending account's password after it supersedes the earlier codes. See the [Registration security notes](registration.md#security-notes).
- **No enumeration.** Every failure is the same `401`. An untrusted email is ignored entirely and not stored.
- **Microsoft tenants.** The default `common` endpoint accepts tokens of any tenant. The subject stored is `tenantId:objectId`, so users of different tenants never collide. If only your organization may sign in, set `IssuerEndpoint` to your tenant's endpoint.
- **The provider can lock users out and in.** Whoever controls the provider account can sign in. For protected accounts, keep `ExternalLoginPolicy = RequireWhenEnabled` so that the local second factor still applies.
- **Secrets.** Facebook validation sends the **user's access token** as a query parameter to Facebook's Graph API (Facebook requires this). The library never logs URLs for that reason. Do not add request logging that records outbound URLs.
- **Provider outages.** Facebook and Microsoft validation calls the provider over the network (Microsoft's OpenID Connect metadata is fetched on each validation). A provider outage becomes a login failure. Plan for it.
- **Last method protection.** The unlink rule prevents a user from removing their last way to sign in. A linked provider that is no longer registered on the server does not count as a usable method.
- **Rate limiting.** Every provider login causes a remote call. Keep the `ExternalLogin` policy on. See [Rate limiting](rate-limiting.md).

## Related

- [Authentication sessions](authentication-sessions.md), [JWT](jwt.md), [Cookie sessions](cookie-sessions.md)
- [Two-factor authentication](two-factor.md), [Verification](verification.md)
- [Account management](account-management.md), including re-authentication
- [Account status and session revocation](account-status-and-session-revocation.md)
- [Authentication events](authentication-events.md) (`ExternalLoginLinked`, `ExternalLoginUnlinked`, `UserRegistered`, `LoginFailed`)
- [Security](security.md), [Extensibility](extensibility.md)
