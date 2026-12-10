# API conventions

This document describes what every endpoint of the library has in common: the response formats, the error contract, the status codes, who may call what, and how cancellation works. Feature documents link here instead of repeating it, and list only what is specific to their endpoints.

Endpoint routes in the documents are relative to the route group you map them under. The examples map under `api`, so `login` is `/api/login`.

## Contents

- [Successful responses](#successful-responses)
- [Error responses](#error-responses)
- [Status codes](#status-codes)
- [Too many requests (429)](#too-many-requests-429)
- [Cross-site requests (403 `forbidden_origin`)](#cross-site-requests-403-forbidden_origin)
- [Who can call what](#who-can-call-what)
- [Requests](#requests)
- [Cancellation](#cancellation)
- [API metadata](#api-metadata)

## Successful responses

Endpoints that create a session or start a verification return a `Result` envelope. Other endpoints return the plain object, or no body.

| Shape | Used by | Example |
| --- | --- | --- |
| `Result<TUserDto, Token>` | Login, external login, two-factor login, registration verification | `{ "code": 200, "succeeded": true, "data": { ...user }, "meta": { "authenticationToken": "...", "expireDate": "..." } }` |
| `Result<...Response>` | Registration, resend, email change (HTTP `202`) | `{ "code": 200, "succeeded": true, "data": { "message": "...", "verificationHandle": "...", "expiresAt": "..." } }`. The exact fields are in the feature document. |
| Plain DTO | Current account, user lookup, role lookup | The user DTO your `IUserMapper` produces. |
| No body (`204`) | Logout, admin reset and revocation endpoints | |

Rules for the envelope:

- **The HTTP status is authoritative.** Clients should branch on the HTTP status, not on `code`. The envelope is only used for successful outcomes, so `code` is normally `200`; failures use the [error formats](#error-responses) below. (The `ResultCode.BadRequest` enum value is `401` for historical compatibility and is never sent as an HTTP status.)
- `succeeded` is `true` only when `code` is `200`. A `202` answer to registration still has `succeeded: true`, because the request was accepted.
- `data` is the user DTO; `meta` carries the session. For a JWT login `meta` holds `authenticationToken` and `expireDate`, plus `refreshToken`, `refreshTokenExpireDate` and `sessionId` when [refresh tokens](refresh-tokens.md) are enabled. Fields that are not relevant are omitted.
- In cookie mode the response sets the session cookie. See [Cookie sessions](cookie-sessions.md) for what the body contains.

### Login continuation (`202`)

When the account needs a second login step, login answers `202 Accepted` with no session:

```json
{ "twoFactorChallenge": "<opaque handle>", "expiresAt": "2026-12-09T12:05:00+00:00", "methods": [ ... ] }
```

The client continues with the [two-factor](two-factor.md) endpoints. This body never contains a token.

## Error responses

Failures use one of three formats. The library never returns exception messages, stack traces, database errors, internal Identity error codes or the reason an account was refused.

### 1. Validation problem (`400`)

ASP.NET Core's `ValidationProblemDetails`. `errors` maps a field or category to a list of messages that are safe to show to a user.

```json
{
  "type": "https://tools.ietf.org/html/rfc9110#section-15.5.1",
  "title": "One or more validation errors occurred.",
  "status": 400,
  "errors": { "password": ["The password does not meet the configured password policy."] }
}
```

Identity errors are reduced to a small set of keys so that they stay stable and reveal nothing:

| Key | Meaning |
| --- | --- |
| `password` | The password does not meet the length or policy rules. |
| `email` | The email address is not valid. |
| `userName` | The user name is not valid. |
| `account` | The account could not be created (for example a duplicate). |
| `request` | Any other failure: the request could not be completed. |

Endpoints may also use their own keys for missing input, for example `InvalidLogin` or `InvalidRegistration`. Those are listed in the feature documents.

### 2. Problem details with a `code` (`401`, `403`, `409`, `423`, `429`)

RFC 9457 `ProblemDetails` with a stable machine-readable `code` extension. Branch on `code`, not on the text.

```json
{ "status": 401, "title": "Authentication failed", "detail": "The username or password is incorrect.", "code": "authentication_failed" }
```

| `code` | Status | When |
| --- | --- | --- |
| `authentication_failed` | 401 | Login failed, or a second-factor attempt failed. One answer covers an unknown user, a wrong password, an unconfirmed or locked account and a wrong or expired code, so the reason is never revealed. |
| `external_authentication_failed` | 401 | The external provider login could not be completed. |
| `too_many_requests` | 429 | A rate limit was hit. See [below](#too-many-requests-429). |
| `forbidden_origin` | 403 | A cookie-authenticated, state-changing request came from an origin that is not trusted. See [below](#cross-site-requests-403-forbidden_origin). |
| `forbidden` | 403 | The operation is not allowed, for example a failed re-authentication. |
| `conflict` | 409 | The operation conflicts with the current state, for example an address that another account holds, or a second-factor setup that is already done. |
| `locked` | 423 | The account is temporarily locked out. |
| `bad_request` | 400 | A fallback for failures that have no validation key. |

### 3. Empty `401` and `403` from ASP.NET Core

When a request to a protected endpoint has no valid session, the ASP.NET Core authentication and authorization middleware answers `401` (not authenticated) or `403` (authenticated but not allowed), usually with an empty body. The refresh endpoint also answers an empty `401` when the refresh token is unknown, expired, revoked or reused. A frontend must handle an empty `401` and `403` as well as the problem bodies above.

## Status codes

The status code is part of the contract. The library uses them consistently:

| Status | Meaning here |
| --- | --- |
| `200 OK` | The operation succeeded. |
| `202 Accepted` | The request was accepted but is not finished: a second login step is required, or a verification code was sent and must be confirmed. The body tells the client what to do next. |
| `204 No Content` | The operation succeeded and there is nothing to return (logout, administrator reset or revocation). |
| `400 Bad Request` | The input is invalid. The body is a validation problem. |
| `401 Unauthorized` | There is no valid session, or the credentials or code were wrong. Login uses one answer for every failure. |
| `403 Forbidden` | The caller is authenticated but not allowed, re-authentication failed, or the origin is not trusted. |
| `404 Not Found` | A lookup or administrator operation named a user or role that does not exist. Endpoints that anonymous callers use for sign-in and recovery never answer `404` for an account, to avoid revealing which accounts exist. |
| `409 Conflict` | The request conflicts with current state. |
| `423 Locked` | The account is locked out. |
| `429 Too Many Requests` | A rate limit applies. |
| `500 Internal Server Error` | Misconfiguration or an unexpected failure. Add `UseExceptionHandler` so that unexpected exceptions return a clean problem response. The library does not convert exceptions into client errors. |

To avoid account enumeration, endpoints that an anonymous caller can reach give the same answer whether or not an account exists. See [Security](security.md).

## Too many requests (429)

When the [rate limiter](rate-limiting.md) rejects a request, the endpoint answers before doing any work:

```
HTTP/1.1 429 Too Many Requests
Retry-After: 30
Content-Type: application/problem+json

{ "status": 429, "title": "Too many requests", "detail": "Too many requests. Try again later.", "code": "too_many_requests" }
```

- `Retry-After` is a whole number of seconds, rounded up, never less than `1`. It is omitted when the limiter cannot tell how long to wait.
- The body never says which limit was hit or what was targeted, so a throttled answer does not depend on whether the account exists.
- Clients should wait for `Retry-After` and must not retry in a tight loop.

## Cross-site requests (403 `forbidden_origin`)

When the cookie session issuer is registered, every state-changing request (any method except `GET`, `HEAD`, `OPTIONS` and `TRACE`) to the login, session, account, email-change, administration, user and role endpoints must carry an `Origin` header that is the API's own origin or one of the `TrustedOrigins` you configured. Otherwise the endpoint does nothing and answers:

```json
{ "status": 403, "title": "Forbidden", "detail": "The request origin is not allowed.", "code": "forbidden_origin" }
```

The anonymous registration, registration verification and password-recovery endpoints (`register`, `register/verify`, `register/resend`, `forgot-password`, `reset-password`) do not perform this check. Browsers send `Origin` automatically on cross-origin and `POST` requests. JWT-only applications are not affected, because the credential is sent explicitly. See [Cookie sessions](cookie-sessions.md).

## Who can call what

| Group | Authentication | Endpoints |
| --- | --- | --- |
| Anonymous | None | Login, external login, two-factor login, registration, verification, forgot and reset password, refresh and logout. |
| Signed in | A valid session | Current account, password change, linked logins, two-factor management, email change, logout of all sessions. |
| Administrator | The `Administrator` role, or the policy you pass | Everything under `admin/users`: create a user, reset two-factor, end a user's sessions, set a user's email. |
| **Unprotected by default** | **None, unless you add it** | User lookup, user claims and roles, roles and role claims. |

The last group matters. `MapUserGetApi`, `MapUserClaimGetApi`, `MapUserRoleGetApi`, `MapRoleGetApi`, `MapRoleClaimGetApi` and their `Manage` counterparts do not require authorization themselves. Map them on a route group that you protect:

```cs
app.MapGroup("api/users")
    .RequireAuthorization("Admin")   // your policy or role requirement
    .MapUserGetApi<IdentityUser, IdentityUserDto>();
```

Anything you map without `RequireAuthorization` is open to anonymous callers. See [User and role management](user-and-role-management.md).

For the `admin/users` endpoints, pass your own authorization policy name to the `Map...` method. Without one, the `Administrator` role is required.

## Requests

- Bodies are JSON. Property names are matched case-insensitively, and the examples use camelCase.
- A missing or malformed body is answered with `400` (by ASP.NET Core's model binding, or by the endpoint itself).
- A verification handle is an opaque string that the server returns and the client sends back. Never build one, and never show it to other users.

## Cancellation

Every endpoint passes `HttpContext.RequestAborted` to the operation. When the client disconnects, the operation is cancelled and the `OperationCanceledException` propagates to ASP.NET Core, which ends the request. Cancellation is never reported as a failure, and no error body is written for a request nobody is waiting for.

Two limits apply:

- Some ASP.NET Core Identity calls (`UserManager` and `SignInManager`) do not take a cancellation token. The library checks the token before it starts writing and lets a write that has started finish, so that saved state is never reported as cancelled.
- [Authentication events](authentication-events.md) are published without the request's token on purpose: the change they report is already saved, so an aborted request must not drop the record.

## API metadata

Every endpoint declares its name, tag, summary and the responses it can produce, so the OpenAPI document you generate (for example with Swashbuckle or `Microsoft.AspNetCore.OpenApi`) lists the status codes and bodies described here.
