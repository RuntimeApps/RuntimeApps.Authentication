# Authentication sessions

How a user signs in and what a "session" is: the login endpoints, the session issuer that turns a successful login into a JWT or a cookie, and the session endpoints that refresh and end sessions.

## Contents

- [Overview](#overview)
- [Requirements and dependencies](#requirements-and-dependencies)
- [Quick start](#quick-start)
- [How a login works](#how-a-login-works)
- [Endpoints](#endpoints)
- [Notes for frontend developers](#notes-for-frontend-developers)
- [Configuration](#configuration)
- [Account status](#account-status)
- [Extensibility](#extensibility)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

A session is what proves, on later requests, that a user already signed in. The library supports two kinds, and an application uses **exactly one**:

| | [JWT](jwt.md) | [Cookie](cookie-sessions.md) |
| --- | --- | --- |
| Credential | A signed access token in the response body, sent as `Authorization: Bearer ...` | An HttpOnly cookie set by the server |
| Typical client | Mobile apps, other servers, single-page apps that manage tokens | Browser applications on the same site |
| Login response | The user and a token | The user only; the cookies are set on the response |
| CSRF protection needed | No | Yes, built in (trusted origin check) |
| Long sessions | Add [refresh tokens](refresh-tokens.md) | Optional [refresh tokens](refresh-tokens.md) in a second cookie |

The kind is chosen by the **session issuer** you register: `UseJwt` registers the JWT issuer and `AddCookieSession` registers the cookie issuer. Registering both for the same user type is refused at startup.

The login endpoints and the session endpoints are separate. `MapAuthenticationApi` maps login. `MapSessionApi` maps refresh and logout, and needs [refresh tokens](refresh-tokens.md).

## Requirements and dependencies

| Needs | Why |
| --- | --- |
| [Identity integration](identity-integration.md) | Users, passwords, the mapper. |
| [JWT](jwt.md) **or** [cookie sessions](cookie-sessions.md) | Without a session issuer, a successful login cannot create a session and fails with an error. |
| A confirmed email address | Password login only accepts users whose `EmailConfirmed` is `true`. Users created through [registration](registration.md) get it when they verify. Users you create yourself must be confirmed. |

Optional features that plug into login: [account status](account-status-and-session-revocation.md) (always active), [two-factor authentication](two-factor.md), [external login](external-login.md), [rate limiting](rate-limiting.md), [authentication events](authentication-events.md) and [refresh tokens](refresh-tokens.md).

## Quick start

A complete minimal example is in the [main ReadMe](../ReadMe.md#quick-start). The login endpoints are one call:

```cs
app.MapGroup("api")
    .MapAuthenticationApi<IdentityUser, IdentityUserDto, string>();
```

This maps `POST /api/login`. With JWT sessions and refresh tokens, add the session endpoints:

```cs
app.MapGroup("api/session")
    .MapSessionApi<IdentityUser, string>();
```

This maps `POST /api/session/refresh`, `POST /api/session/logout` and `POST /api/session/logout/all`. The prefix is whatever `MapGroup` you choose; the routes below are written without it.

Map the endpoints after you register all services. `MapAuthenticationApi` checks at mapping time whether an external login provider or two-factor login is registered, and adds `login/external` and `login/two-factor` only if so. It also needs `IUserAccountService<TUser>` and `IUserMapper<TUser, TUserDto>` and throws a clear error if one is missing.

## How a login works

`POST /login` calls `IUserAccountService<TUser>.LoginAsync`, which does these steps in order:

1. Look up the user by user name.
2. If there is no such user, or the email is not confirmed, answer exactly as for a wrong password. (The reason is recorded in the [audit event](authentication-events.md) only.)
3. Check the password through `ISignInManager`, counting a failure towards [lockout](security.md#brute-force-protection).
4. If the password was right, ask the [account status policy](account-status-and-session-revocation.md) whether the account may sign in. A refusal looks like a wrong password.
5. If the user has [two-factor authentication](two-factor.md) enabled, answer `202` with a challenge instead of a session. The session is issued when the second step succeeds.
6. Otherwise call the session issuer, which creates the JWT (and refresh token) or sets the cookie, and answer `200`.

[External login](external-login.md) and [registration completion](registration.md) end at the same session issuer, so a session looks the same however the user signed in.

## Endpoints

Paths are relative to the group you map them in. Error bodies follow [API conventions](api-conventions.md).

### Login

| Method and path | Who | Purpose |
| --- | --- | --- |
| `POST /login` | Anonymous | Sign in with a user name and password. |
| `POST /login/external` | Anonymous | Sign in with a provider token. Mapped only when an [external login](external-login.md) provider is registered. |
| `POST /login/two-factor` | Anonymous | Complete a login with a second factor. Mapped only when [two-factor](two-factor.md) login is registered. |
| `POST /login/two-factor/send` | Anonymous | Send a code for an email or SMS second factor. Same condition. |

**`POST /login`**

Request:

```json
{ "userName": "demo", "password": "Demo-Passw0rd!" }
```

| Status | When | Body |
| --- | --- | --- |
| `200` | The login succeeded | `{ "code": 200, "succeeded": true, "data": <user>, "meta": <token> }`. In JWT mode `meta` holds `authenticationToken` and `expireDate`, plus `refreshToken`, `refreshTokenExpireDate` and `sessionId` when [refresh tokens](refresh-tokens.md) are on. In cookie mode there is no token; the cookies are in the `Set-Cookie` headers. |
| `202` | A second factor is required | `{ "requiresTwoFactor": true, "twoFactorChallenge": "...", "expiresAt": "...", "methods": [...] }`. No session yet. |
| `400` | The user name or password is missing | A validation problem. |
| `401` | Wrong credentials, unknown user, unconfirmed email, locked account or an account the policy refuses | A problem with `code: "authentication_failed"`. Always identical. |
| `403` | Cookie mode only: the request's `Origin` is not trusted | A problem with `code: "forbidden_origin"`. |
| `429` | A [rate limit](rate-limiting.md) was hit | A problem with `code: "too_many_requests"` and a `Retry-After` header. |

Login deliberately does not say whether the account exists, whether the password was right or whether the account is locked.

`POST /login/external`, `POST /login/two-factor` and `POST /login/two-factor/send` are described in [External login](external-login.md) and [Two-factor authentication](two-factor.md).

### Session

Mapped by `MapSessionApi`. Requires [refresh tokens](refresh-tokens.md) and one session issuer; the application fails at startup if either is missing.

| Method and path | Who | Purpose |
| --- | --- | --- |
| `POST /refresh` | Anonymous (the refresh token is the credential) | Exchange a refresh token for a new session. |
| `POST /logout` | Anonymous | End the current session. |
| `POST /logout/all` | Signed-in user | End every session of the user. |

**`POST /refresh`**

- **JWT:** send `{ "refreshToken": "..." }`. The answer is `200` with the new token (`authenticationToken`, `expireDate`, `refreshToken`, `refreshTokenExpireDate`, `sessionId`). The old refresh token is now spent.
- **Cookie:** send no body. The server reads the refresh cookie, sets a new session cookie and a new refresh cookie, and answers `204`.
- Any problem with the token (unknown, expired, already used, revoked, or the account is no longer allowed) answers an empty `401`. A malformed JSON body answers `400`. Rate limits answer `429`.

**`POST /logout`**

- **JWT:** send `{ "refreshToken": "..." }`. **Cookie:** send nothing.
- Answers `204`, including when the token is unknown or missing (a malformed JSON body answers `400`). It ends the refresh session. In cookie mode it also signs the cookie out and removes the refresh cookie.
- In JWT mode an access token that was already issued stays valid until it expires, because a signed token cannot be recalled. Use short access token lifetimes, or `logout/all`.

**`POST /logout/all`**

- Requires a signed-in user (`401` otherwise).
- Revokes every refresh session of the user and rotates the security stamp, so access tokens and cookies issued earlier stop working too. Answers `204`.

In cookie mode these three also require a trusted `Origin` header (see [Cookie sessions](cookie-sessions.md#csrf-protection)).

## Notes for frontend developers

**JWT clients**

1. Send `POST /login`. On `200`, store `authenticationToken` and, if present, `refreshToken`. Keep them out of `localStorage` if you can: any script on the page can read it. Memory plus a refresh on page load is safer.
2. Send `Authorization: Bearer <authenticationToken>` on API calls.
3. When the token is about to expire (`expireDate`), or a call returns `401`, call `POST /refresh` with the refresh token. **Replace the stored refresh token with the new one on every refresh.** Each refresh token works once. Sending an old one signs the whole session out, which is how the server detects theft.
4. Make sure only one refresh runs at a time. Two parallel refreshes with the same token look like theft, and the second one ends the session.
5. If `POST /refresh` returns `401`, the session is over. Send the user to the login screen.

**Cookie clients**

1. Send `POST /login` with `credentials: "include"`. The response sets the cookies; there is no token to store.
2. Send every request with `credentials: "include"`. The browser attaches the cookies.
3. Send state-changing requests from an allowed origin. The server rejects a missing or untrusted `Origin` header with `403 forbidden_origin`. Browsers add it themselves to cross-origin and `POST` requests.
4. A `401` means the session ended or expired. If refresh tokens are on, try `POST /refresh` (no body) once, then retry the call.
5. A cross-origin client needs matching CORS settings on the server (`AllowCredentials`) in addition to the trusted origin. See [Cookie sessions](cookie-sessions.md).

**Both**

- Handle `202` from login: show the second step and continue with [two-factor](two-factor.md).
- Treat every `401` from login as "wrong user name or password". The API never tells you more.
- Respect `Retry-After` on `429`. It is in whole seconds.

## Configuration

This feature has no options of its own. Session behavior is configured in:

- [JWT](jwt.md#configuration): signing key, issuer, audience, access token lifetime, session validation.
- [Cookie sessions](cookie-sessions.md#configuration): cookie name, expiry, SameSite, trusted origins.
- [Refresh tokens](refresh-tokens.md#configuration): lifetimes, reuse handling, refresh cookie.
- [Rate limiting](rate-limiting.md): limits for login, refresh and the other endpoints.

Password rules, lockout and uniqueness come from `IdentityOptions`; see [Identity integration](identity-integration.md#configuration).

## Account status

Every way into a session asks the [account status policy](account-status-and-session-revocation.md), and so does every use of a session afterwards:

| Moment | Purpose passed to the policy | If refused |
| --- | --- | --- |
| Password login | `PasswordLogin` | Same `401` as a wrong password. |
| External login | `ExternalLogin` | Same failure as any external login error. |
| Second factor | `TwoFactor` | Same failure as a wrong code. |
| Completing a registration | `RegistrationCompletion` | Same failure as a wrong verification code. |
| Refresh | `Refresh` | Empty `401`; a permanent refusal also ends all of the user's sessions. |
| Every request with a JWT or cookie | `SessionValidation` | `401`; the cookie is removed. |

So suspending an account takes effect for new logins, for refreshes and for sessions already in use.

## Extensibility

| Interface | What it does |
| --- | --- |
| `IUserAccountService<TUser>` | The login operations: `LoginAsync`, `ExternalLoginAsync` and `CompleteRegistrationAsync`. Each returns a `Result<TUser, Token>`. The default implementation has virtual methods, so you can derive from `UserAccountService<TUser, TKey>` to change a step. |
| `IAuthenticationSessionIssuer<TUser>` | Creates the session for an eligible user. `Mode` says whether it is `Jwt` or `Cookie` (refresh and logout use it), and `IssueAsync` returns the token, or `null` for cookies. Implement it to issue another kind of session. It must set `Mode` to a value other than `Unspecified` for the session endpoints to work. |
| `IUserMapper<TUser, TUserDto>` | Shapes the `data` of the response. See [Identity integration](identity-integration.md#the-user-mapper). |

Replace `IUserAccountService<TUser>` by registering your own before the library (see [Extensibility](extensibility.md#how-to-replace-a-service)). A session issuer is registered with `AddScoped`; a second, different issuer for the same user type is refused at startup.

## Security notes

- **Uniform failures.** Wrong password, unknown user, unconfirmed email, lockout and a refused account all produce the same `401`. Keep that when you write your own endpoints on top of `IUserAccountService`.
- **Brute force.** Lockout counts failed passwords, and [rate limiting](rate-limiting.md) slows repeated attempts per client and per user name. Use both on a public API.
- **No tokens on `202`.** A login that needs a second step returns no access or refresh token.
- **Refresh tokens are single-use.** A reused token ends the session (see [Refresh tokens](refresh-tokens.md)).
- **Plain HTTP.** Serve the API over HTTPS only. Cookie sessions refuse to start with a cookie that can be sent over HTTP.
- **Timing.** The login response time is not equalized between "unknown user" and "wrong password". See [Security](security.md#account-enumeration).

## Related

- Samples: [basic (JWT)](../Samples/RuntimeApps.Authentication.Sample/), [cookie](../Samples/RuntimeApps.Authentication.Sample.CookieAuthentication/).
- Previous: [Identity integration](identity-integration.md). Next: [JWT](jwt.md) or [Cookie sessions](cookie-sessions.md), then [Refresh tokens](refresh-tokens.md).
- [API conventions](api-conventions.md) · [Security](security.md) · [Extensibility](extensibility.md)
