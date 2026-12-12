# Account management

Endpoints for the signed-in user to read and maintain their own account: view the profile, change the password, add a password to an account that has none, and (when the features are registered) manage linked external logins and two-factor authentication.

## Contents

- [Overview](#overview)
- [Requirements and dependencies](#requirements-and-dependencies)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Endpoints](#endpoints)
- [Notes for frontend developers](#notes-for-frontend-developers)
- [Configuration](#configuration)
- [Re-authentication](#re-authentication)
- [Account status](#account-status)
- [Extensibility](#extensibility)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

`MapAccountManagementApi` maps one group of endpoints for the current user. The core set is mapped by default; the two password endpoints can be left out (see [Configuration](#configuration)):

| Endpoint | Purpose |
| --- | --- |
| `GET /` | The current user's account. |
| `POST password/change` | Change the password with the current one. |
| `POST password` | Add a password to an account that has none. |

Two more sets appear **only if the feature behind them is registered**, so you add them by registering the feature, not by extra mapping:

| Set | Appears when | Documented in |
| --- | --- | --- |
| `GET logins`, `POST logins/link`, `POST logins/unlink` | An external login provider is registered | [External login](external-login.md) |
| `GET two-factor`, `POST two-factor/methods/{method}/setup`, `POST two-factor/methods/{method}/confirm`, `POST two-factor/disable` | `AddTwoFactor` is registered | [Two-factor authentication](two-factor.md) |

Changing the **email address** is a separate, verified flow: [Email change](email-change.md).

## Requirements and dependencies

- A signed-in user ([JWT](jwt.md) or [cookie sessions](cookie-sessions.md)).
- The Identity managers and a [user mapper](identity-integration.md) (`IUserManager`, `IUserPasswordManager`, `IUserMapper<TUser, TUserDto>`). The mapping method throws at startup if one is missing.
- Optional: [session revocation](account-status-and-session-revocation.md) (ends sessions after a password change), [rate limiting](rate-limiting.md), [authentication events](authentication-events.md) (`PasswordChanged`, `PasswordAdded`).

## Quick start

```cs
app.MapGroup("api/account")
    .WithTags("Account APIs")
    .MapAccountManagementApi<IdentityUser<int>, IdentityUserDto<int>, int>();
```

Read the account:

```http
GET /api/account
Authorization: Bearer <token>

200 OK
{ "id": 7, "userName": "ada@example.com", "email": "ada@example.com", ... }
```

The body is whatever your `IUserMapper.ToDto` returns, so it can include your own fields ([Identity integration](identity-integration.md)).

Change the password:

```http
POST /api/account/password/change
Authorization: Bearer <token>

{ "currentPassword": "S3cure!pass", "newPassword": "N3w!Passw0rd" }

200 OK
```

The [email verification sample](../Samples/RuntimeApps.Authentication.Sample.EmailVerification/) and the [two-factor sample](../Samples/RuntimeApps.Authentication.Sample.TwoFactor/) map this group next to the features it extends.

## How it works

The endpoints use the user in the access token or session cookie (`GetUserAsync`). A token for a user that no longer exists returns `401`. The group requires authorization and, in cookie mode, the [trusted-origin check](cookie-sessions.md).

### Change password

1. Counts the attempt against the rate limit policy `ChangePassword`, keyed by the user id from the token and the client address. This is needed because a wrong **current** password in `ChangePasswordAsync` does **not** count toward Identity lockout.
2. Calls Identity `ChangePasswordAsync` (current password check, then the password validators).
3. On success publishes `PasswordChanged` and revokes **all** sessions of the account (`SessionRevocationReasons.PasswordChanged`): refresh tokens are revoked and the security stamp changes, so access tokens and cookies issued earlier stop working. **That includes the session that made the request.**

### Add a password

For an account that signed up through an external provider and has no password. Calls Identity `AddPasswordAsync` (fails if a password already exists), publishes `PasswordAdded` and revokes all sessions (`SessionRevocationReasons.PasswordAdded`).

## Endpoints

Everything requires a signed-in user.

### `GET /`

| Status | Meaning |
| --- | --- |
| `200` | The account, as your DTO type. |
| `401` | Not signed in, or the user no longer exists. |
| `403` | Signed in but not allowed (for example a failed authorization policy or origin check). |

### <a id="change-password"></a>`POST password/change`

Body: `{ "currentPassword": "...", "newPassword": "..." }`. Both are required.

| Status | Meaning |
| --- | --- |
| `200` | The password changed. All sessions ended. |
| `400` | A field is missing, the current password is wrong, or the new password fails the rules (the errors list the rules). |
| `401` | Not signed in. |
| `403` | Not allowed. |
| `429` | Policy `ChangePassword`. |

### `POST password`

Body: `{ "password": "..." }`

| Status | Meaning |
| --- | --- |
| `200` | The password was added. All sessions ended. |
| `400` | Missing password, the account already has one, or the password fails the rules. |
| `401`, `403` | Not signed in, or not allowed. |

### External logins and two-factor

Mapped automatically when the feature is registered. Summary only. See the feature documents for the full contract.

| Endpoint | Purpose | Notes |
| --- | --- | --- |
| `GET logins` | List linked providers (`ExternalLoginSummary`). | |
| `POST logins/link` | Link a provider to the account. | Body `LinkExternalLoginModel`: `provider`, `token`, and [re-authentication](#re-authentication). Policy `LinkExternalLogin`. `200`, `400`, `401`, `403`, `409` (the identity belongs to another account), `429`. |
| `POST logins/unlink` | Remove a provider. | Body `{ "provider": "..." }`. Refuses to remove the last way to sign in (`409`). |
| `GET two-factor` | Two-factor status of the account. | |
| `POST two-factor/methods/{method}/setup` | Start enrolling a method. | Requires re-authentication. The response is `Cache-Control: no-store` because it can contain a secret. `200`, `400`, `409`, `423`, `429`. |
| `POST two-factor/methods/{method}/confirm` | Finish enrolling with a code. | Body `{ "code": "..." }`. |
| `POST two-factor/disable` | Turn a method off. | Body `{ "method": "...", "code": "..." }` plus re-authentication. |

The two-factor endpoints share the rate limit policy `TwoFactorManagement`.

## Notes for frontend developers

- **After a password change or add, the current session is over.** Both calls end every session of the account, including the one you just used. Treat `200` as "signed out": clear tokens and cached state, show "Your password was changed, sign in again", and open the sign-in screen. Do not call another endpoint and expect it to work.
- A `400` on `password/change` does not say whether the current or the new password was the problem in a way you should rely on. Show the returned error messages. Wrong current passwords are rate limited, so do not retry automatically.
- Read the password rules from the `400` errors. The server is authoritative.
- Use `GET /` to build the account screen and to decide which sections to show. Use `GET logins` (external logins) and `GET two-factor` (two-factor) for those sections. A `404` on those routes means the feature is not registered on this server, so hide the section.
- An account with no password (provider-only) must see "Set a password" (`POST password`) instead of "Change password". If the server was mapped with `mapAddPassword: false` or `mapChangePassword: false`, the matching endpoint answers `404`; hide that action in your UI.
- Sensitive actions (linking a login, setting up or turning off two-factor, changing the email) ask for [re-authentication](#re-authentication). Show a password prompt, or a provider sign-in for users without a password.
- In cookie mode the browser sends the cookie automatically. Make these calls from your own site's origin so the [origin check](cookie-sessions.md) passes.

## Configuration

Account management has no options class. Two parameters of the mapping method decide which password endpoints exist, and these other settings affect it:

| Setting | Effect |
| --- | --- |
| `mapChangePassword` (default `true`) | `false` leaves out `POST password/change`. The endpoint is then absent and answers `404`. |
| `mapAddPassword` (default `true`) | `false` leaves out `POST password`. Use it when accounts must sign in only through an external provider, or when you want your own check in front of it (see the security notes). The endpoint is then absent and answers `404`. |
| Identity password options (`AddValidators(options => options.Password...)`) | Rules for the new password. See [Identity integration](identity-integration.md). |
| [Rate limiting](rate-limiting.md) policies `ChangePassword`, `LinkExternalLogin`, `TwoFactorManagement` | Limits for the sensitive actions. |
| A registered `ISessionRevocationService` | Whether and how sessions end. See [Account status and session revocation](account-status-and-session-revocation.md). |
| Cookie settings and trusted origins | How the cookie-mode origin check decides. See [Cookie sessions](cookie-sessions.md). |

## Re-authentication

Some actions require fresh proof that the person at the keyboard is the account's owner, not just a holder of a session. `Reauthenticator<TUser>` does this check. It is used by [email change](email-change.md), [two-factor setup and disable](two-factor.md) and linking an external login. The request carries one of:

| Field | Meaning |
| --- | --- |
| `currentPassword` | The account's password. A wrong password counts toward Identity lockout. If a password is sent, it alone decides. There is no fallback to the provider token. |
| `reauthenticationProvider` and `reauthenticationToken` | A fresh token from an [external provider](external-login.md) that is **already linked to this account**. |

A locked-out account never passes. Failure is `403`. An account with no password and no linked provider cannot satisfy it, so such an account must first add a password (`POST password`) or link a provider.

## Account status

Account management does not issue sessions, so the [account status policy](account-status-and-session-revocation.md) is not consulted here. The bearer token or cookie was validated when the request arrived, and session validation (`SessionValidation` purpose) already refuses accounts the policy blocks. A password change ends the sessions, and the next sign-in goes through the policy.

## Extensibility

| Interface | What it does |
| --- | --- |
| `IUserPasswordManager<TUser>` | Password operations used here (`ChangePasswordAsync`, `AddPasswordAsync`, `HasPasswordAsync`). One of the ten interfaces that `RuntimeAppsUserManager` implements. |
| `IUserManager<TUser>` | Resolves the current user (`GetUserAsync`). |
| `IUserMapper<TUser, TUserDto>` | Shapes the `GET /` response. |
| `ISessionRevocationService<TUser>` | Ends sessions after a password change. |
| `Reauthenticator<TUser>` | The re-authentication check. Override `IsReauthenticatedAsync`. |

Replace a service by registering it before the library's call. See [Extensibility](extensibility.md).

## Security notes

- **Adding a password needs no re-authentication, by design.** `POST password` requires only a signed-in session, the same as the other endpoints of this group that do not change a credential someone already has. A holder of a valid session of a provider-only account can therefore give the account a password. Keep this in mind when you decide how long sessions live and who can hold one: a stolen session of such an account can be turned into a lasting password login. Adding a password ends every session, so the original owner is signed out and will notice. If your application needs a stricter rule, map the group with `mapAddPassword: false` and provide your own endpoint with the check you need. Changing a password with `POST password/change` is different: it needs the current password.
- **Password change ends all sessions,** which is the right default after a credential change, and it also helps when a session was stolen.
- **`403` versus `401`.** A signed-in user who is not allowed gets `403`. An unknown user in a valid token gets `401`.
- **Rate limits matter.** The change endpoint's wrong-password count is **not** part of Identity lockout, so keep the `ChangePassword` limit enabled. Without [rate limiting](rate-limiting.md) a stolen session can guess the current password without a bound.
- **Responses never include credentials.** The account DTO is yours. Do not add password hashes, security stamps or tokens to your mapper.
- **Cookie mode.** The group checks the request origin in cookie mode. Keep the allowed origins narrow. See [Security](security.md).

## Related

- [Email change](email-change.md)
- [External login](external-login.md) and [Two-factor authentication](two-factor.md) for the conditional endpoints
- [Forgot password](forgot-password.md) when the current password is unknown
- [Account status and session revocation](account-status-and-session-revocation.md)
- [Identity integration](identity-integration.md), [Cookie sessions](cookie-sessions.md), [API conventions](api-conventions.md)
