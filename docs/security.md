# Security

This document describes the security behavior the library gives you by default, what it deliberately does not do, and what stays your responsibility when you run it. Feature documents add details for their own endpoints.

To report a vulnerability, see [SECURITY.md](../SECURITY.md). Do not open a public issue.

## Contents

- [What the library does and what you do](#what-the-library-does-and-what-you-do)
- [Secure defaults](#secure-defaults)
- [Account enumeration](#account-enumeration)
- [Brute-force protection](#brute-force-protection)
- [Sessions and tokens](#sessions-and-tokens)
- [Cross-site request forgery and CORS](#cross-site-request-forgery-and-cors)
- [Verification codes and Data Protection](#verification-codes-and-data-protection)
- [External login](#external-login)
- [Administrative endpoints](#administrative-endpoints)
- [Secrets and logging](#secrets-and-logging)
- [Production checklist](#production-checklist)
- [What is not covered](#what-is-not-covered)

## What the library does and what you do

The library builds on ASP.NET Core Identity, so password hashing, lockout and token providers are Identity's. The library adds the API around them and keeps the sensitive decisions (who may sign in, when a session ends, what an error reveals) in one place each. It cannot secure the environment around it: TLS, key storage, network limits, which routes are exposed and who may reach them are yours.

## Secure defaults

Most protection is on without configuration. These are the defaults, and where each is described:

| Area | Default | Details |
| --- | --- | --- |
| Failed logins | Count toward Identity lockout. | [Brute-force protection](#brute-force-protection) |
| Login failures | One `401 authentication_failed` for every cause. | [Account enumeration](#account-enumeration) |
| JWT settings | Refused at startup if weak or incomplete, in every environment, with no switch to turn the checks off. | [JWT](jwt.md) |
| JWT sessions | Tied to the user's security stamp, so a password change or revocation ends issued tokens. | [Account status and session revocation](account-status-and-session-revocation.md) |
| Session cookie | `__Host-` prefix, `HttpOnly`, `Secure` always, `SameSite=Lax`, 8 hours sliding; startup fails if these rules are broken. | [Cookie sessions](cookie-sessions.md) |
| Refresh cookie | `__Host-` prefix, `HttpOnly`, `Secure`, `SameSite=Strict`. | [Refresh tokens](refresh-tokens.md) |
| Refresh tokens | Stored only as a hash, rotated on every use, and the whole token family is revoked when an old one is reused. Absolute session lifetime of 90 days. | [Refresh tokens](refresh-tokens.md) |
| Cookie-authenticated writes | Rejected unless the `Origin` is trusted. | [CSRF](#cross-site-request-forgery-and-cors) |
| Authentication events | Contain no secrets, and no client address. | [Authentication events](authentication-events.md) |
| Registration | Validates the password before looking the account up, so the response does not reveal an existing account. | [Registration](registration.md) |
| Email confirmation | Required for sign-in once verification is registered. | [Verification](verification.md) |

## Account enumeration

An attacker who can tell whether an email or user name has an account can target it. The anonymous endpoints are built to give the same answer in both cases:

| Endpoint | What stays the same |
| --- | --- |
| Login | An unknown user, a wrong password, an unconfirmed account, a locked-out account and a blocked account all return `401 authentication_failed`. |
| Second-factor login | A wrong, replayed or expired code, an unknown or used challenge and an ineligible account return one answer. |
| External login | Failures are generic (`external_authentication_failed`). |
| Forgot password | The answer is the same whether or not the account exists. |
| Registration | The password is validated before the account lookup (`ValidatePasswordBeforeAccountLookup`, on by default), and the response message is generic. |
| Email change | An address that another account holds gets the same answer as any other address (a handle that never completes). |
| Throttled requests | A `429` is returned before any lookup, so it does not depend on the account. |

Two limits you should know:

- **Timing.** The library does not equalize response times, so a determined attacker can in principle tell requests apart by how long they take. Rate limiting makes this expensive but does not remove it.
- **Your own endpoints.** Anything you add (a "does this user exist" check, a verbose error) is outside these guarantees.

## Brute-force protection

Two independent layers apply to password guessing:

1. **Identity lockout.** Every failed password login counts toward lockout. After the number of failures set in `IdentityOptions.Lockout` (Identity's default is 5 failures for 5 minutes), the account is locked and login answers like any other failure. Configure it with `AddValidators(options => ...)` or the usual `IdentityOptions`.
2. **Rate limiting** (optional, recommended for any public API). `AddAuthenticationRateLimiter` counts attempts per client address and per account for login and the other sensitive endpoints, and answers `429` with `Retry-After`. See [Rate limiting](rate-limiting.md).

Lockout alone lets an attacker lock real users out by guessing wrongly on purpose. The per-client and per-account limits of the rate limiter reduce that. The built-in limiter keeps its counters in process memory, so with several instances each counts separately. For shared limits, register your own `IAuthenticationRateLimiter` or limit at your gateway.

## Sessions and tokens

- **JWT.** The signing key, algorithms, issuer, audience and lifetime are checked when the application starts. A weak key (a symmetric key under 256 bits, an RSA key under 2048 bits), `none` as an algorithm, a disabled validation flag or a missing issuer or audience stops the application. See [JWT](jwt.md), including key rotation.
- **Revocation.** Revoking a user's sessions revokes their refresh tokens and rotates the security stamp, which makes already issued cookie sessions and JWTs invalid. The library does this after a password change or addition, a password reset, an email change, a two-factor reset, logout of all sessions and an administrator's request. Changing a user's roles or claims invalidates issued access tokens so that clients pick up the new permissions on their next refresh. Changes to a role itself (update, delete, role claims) do not end any session, so keep access token lifetimes short. See [Account status and session revocation](account-status-and-session-revocation.md).
- **Account status.** One policy decides whether an account may sign in or keep a session. The default refuses a locked-out account, an account whose email is not confirmed (unless it signs in with an external provider) and an account `CanSignIn` refuses. Replace it to add your own rules, such as a disabled flag.
- **Refresh tokens.** They are single-use. Presenting an old one revokes the whole family (`RevokeFamilyOnReuse`, on by default), so a stolen token is detected the first time both the thief and the owner use it.

## Cross-site request forgery and CORS

When you use cookie sessions, the browser attaches the cookie to any request to your API, including one started by another site. The library covers its login, session, account, email-change, administration, user and role endpoints by requiring a trusted `Origin` header on state-changing requests, and gives you `RequireTrustedOrigin` for yours. The anonymous registration, verification and password-recovery endpoints are not covered; `register/verify` signs the user in, so see its note in [Registration](registration.md#security-notes). `SameSite=Lax` and `Strict` cookies add a second layer.

**CORS is not CSRF protection.** CORS controls what a page may read from a response; it does not stop the server from acting on a request. Configure both: `CookieSessionOptions.TrustedOrigins` for who may change state, and your CORS policy for who may read. Allowing an origin in one does not trust it in the other. JWT applications that send the token in an `Authorization` header are not exposed to CSRF. See [Cookie sessions](cookie-sessions.md).

## Verification codes and Data Protection

Verification codes (registration, password reset, email change) are protected with ASP.NET Core Data Protection and bound to the request, user, purpose, channel and destination. The store keeps the protected value, not the code itself. Pending codes are short-lived, limited in attempts and in sends, and a new code invalidates the previous one.

Two consequences for you:

- The protected value is **encrypted, not hashed**. Anyone who has both the database row and the Data Protection keys can read a pending code. Keep the key ring out of the database that holds verification requests, and protect it as you would any secret.
- The key ring must be **persistent and shared** across restarts and instances. If it is lost, or each instance has its own, pending codes cannot be verified. Configure `AddDataProtection().PersistKeysTo...` for your hosting.

Refresh tokens and the used two-factor codes are stored as hashes. Authentication events never contain codes or tokens.

## External login

The client sends a provider token, and the API validates it with the provider. The decision that matters is whether to trust the email address the provider reports, because it can link an existing account to the external identity.

- Trust is configured per provider (`EmailTrust`) and decided by `IExternalLoginEmailTrustPolicy`. An untrusted email never links to an existing account.
- A custom provider sets its own trust mode on the result it returns. The default `Verified` trusts Google only, and `Always` is safe only when the provider proves mailbox ownership. A custom provider must also return its stable subject id as `LoginInfo.ProviderKey`, never a token.
- When a new external identity matches an unconfirmed email registration, the unconfirmed account is neutralized and linked only if the email is trusted, so someone cannot take over an address they do not control.
- Unlinking is refused when the provider is the account's last way to sign in.
- Linking an external login to the current account needs fresh re-authentication.

See [External login](external-login.md).

## Administrative endpoints

Every route under `admin/users` requires the `Administrator` role, or the authorization policy you pass to its `Map...` method. They are the way to create confirmed users, reset a user's two-factor, end a user's sessions and set a user's email.

The user, role, claim and role-claim endpoints are different: **they do not require authorization on their own.** Map them on a route group that you protect, and treat an unprotected mapping as a vulnerability. See [API conventions](api-conventions.md#who-can-call-what) and [User and role management](user-and-role-management.md).

Protect the account that holds the `Administrator` role with two-factor authentication.

## Secrets and logging

- Keep the JWT signing key, provider client secrets and mail credentials in user secrets, environment variables or a secret store. Never in `appsettings.json` or source control.
- The library is built not to log passwords, tokens or verification codes, and your sinks and senders must not either. The sample console senders print codes in clear text and refuse to run outside the Development environment.
- Authentication events carry the event type, outcome, user id, session id and a failure reason, and no emails, handles or submitted user names. The client address is off by default, because it is personal data; enable it only with a retention rule for your log.
- Error responses never include exception text or the reason an account was refused. Add `UseExceptionHandler` so unexpected exceptions follow the same rule.

## Production checklist

1. Serve the API over HTTPS only, and configure forwarded headers when you run behind a proxy, so the request scheme and host are the public ones (the origin check and secure cookies depend on it).
2. Store the JWT signing key and every secret outside the repository. Plan key rotation using the [JWT guide](jwt.md).
3. Persist and share the Data Protection key ring.
4. Register the rate limiter, or limit at the gateway. Decide what happens with several instances.
5. Map user, role and claim endpoints only on protected route groups.
6. Pass your own authorization policy to the `admin/users` mappings and require two-factor for administrators.
7. Add `UseExceptionHandler` and keep detailed errors out of responses.
8. Schedule the cleanup of refresh tokens and two-factor challenges. The library never runs cleanup by itself.
9. Replace the sample console senders with a real email and SMS sender.
10. Register an authentication event sink so that logins, failures and revocations are recorded.
11. Use EF Core migrations for the tables the features add.
12. Set a restrictive CORS policy, and list only the origins that need state-changing access in `TrustedOrigins`.

## What is not covered

- Denial-of-service and volumetric abuse. Use your gateway or platform for that.
- Distributed rate limiting. The built-in limiter is in-process.
- Breached-password checks. Add one as an `IPasswordValidator<TUser>`.
- Timing-based account enumeration, described above.
- The security of your database, host, network and CI.
