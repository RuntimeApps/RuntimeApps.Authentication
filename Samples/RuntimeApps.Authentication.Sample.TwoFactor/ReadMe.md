# Two-factor authentication sample
Shows API-based two-factor authentication (2FA) with `RuntimeApps.Authentication`: an authenticator app (built in)
and email codes (added by this sample). The sample uses `int` user keys, JWT, SQLite and console output instead of email.

## File descriptions

File | Usage
--- | ---
[Program](./Program.cs) | `AddTwoFactor`, the email token provider and method, the challenge store, the cleanup worker and the endpoint mapping.
[ApplicationDbContext](./ApplicationDbContext.cs) | Adds the two-factor challenge tables with `AddTwoFactorChallengeEntity<int>()`.
[Services/EmailTwoFactorMethod](./Services/EmailTwoFactorMethod.cs) | The email second factor. Derives from `CodeDeliveryTwoFactorMethod` and only says how to deliver the code (it prints it to the console).
[TwoFactorCleanupWorker](./TwoFactorCleanupWorker.cs) | Example scheduler for `ITwoFactorCleanupService`. The library never runs cleanup by itself.

## Run it

1. Set the JWT signing key (a long random value; 32 or more characters is recommended) in user secrets or an environment variable:
   `dotnet user-secrets set "Authentication:Jwt:SigningKey" "<a long random value>"`
2. No mail server is needed. The sample prints registration codes and email second-factor codes to the console window
   instead of sending them (it only runs in `Development`, because the console shows codes in clear text). For real email with
   MailKit see the [email verification sample](../RuntimeApps.Authentication.Sample.EmailVerification/).
3. Run the project. In Development it creates the SQLite database with `EnsureCreated`. Real applications should use EF Core migrations.

The commands below use `https://localhost:7034`; add `-k` to curl if your development certificate is not trusted.
Fields named `Challenge`, `Code` and so on are case-insensitive in JSON.

## Walkthrough

### 1. Register and confirm the email address

```sh
curl -k -X POST https://localhost:7034/api/register -H "Content-Type: application/json" \
  -d '{"userInfo":{"userName":"alice","email":"alice@example.com"},"password":"Passw0rd!x"}'
```

The response contains a `verificationHandle`; the code is printed in the console. Confirm it:

```sh
curl -k -X POST https://localhost:7034/api/register/verify -H "Content-Type: application/json" \
  -d '{"verificationHandle":"<handle>","code":"<code from the console>"}'
```

The result contains the user and a token (`meta.authenticationToken`). Use it as `<token>` below. A confirmed email
is required before the email method can be enrolled; a confirmed email alone never turns 2FA on.

### 2. Set up the authenticator app

Setup always requires re-authentication with the current password.

```sh
curl -k -X POST https://localhost:7034/api/account/two-factor/methods/authenticator/setup \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"currentPassword":"Passw0rd!x"}'
```

The response (`Cache-Control: no-store`) contains `properties.sharedKey` and `properties.authenticatorUri`
(`otpauth://...`). Add the key to an authenticator app, then confirm with a code from the app. Confirming turns 2FA on:

```sh
curl -k -X POST https://localhost:7034/api/account/two-factor/methods/authenticator/confirm \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"code":"123456"}'
```

`GET /api/account/two-factor` shows the status: whether 2FA is on and which methods are enrolled.

### 3. Log in with a second step

```sh
curl -k -X POST https://localhost:7034/api/login -H "Content-Type: application/json" \
  -d '{"userName":"alice","password":"Passw0rd!x"}'
```

Because 2FA is on, the response is `202 Accepted` with no token:

```json
{ "requiresTwoFactor": true, "twoFactorChallenge": "<handle>", "expiresAt": "...",
  "methods": [ { "name": "authenticator", "requiresSend": false } ] }
```

Complete the login with a code. A challenge is single use and expires quickly:

```sh
curl -k -X POST https://localhost:7034/api/login/two-factor -H "Content-Type: application/json" \
  -d '{"challenge":"<handle>","method":"authenticator","code":"123456"}'
```

A wrong code, an expired or used challenge, an unknown method and an ineligible account all return the same
`401` with code `authentication_failed`.

### 4. Add the email method

While 2FA is on, only delivery methods (email) can be added, and setup needs the password **and** a current code
from a method you already have:

```sh
curl -k -X POST https://localhost:7034/api/account/two-factor/methods/email/setup \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"currentPassword":"Passw0rd!x","currentMethod":"authenticator","currentCode":"123456"}'
```

A code is printed in the console. Confirm it with `POST /api/account/two-factor/methods/email/confirm` and `{"code":"<code>"}`.

### 5. Log in with email

After the password step, the `methods` list includes `{"name":"email","requiresSend":true}`. Ask for the code, then complete the login:

```sh
curl -k -X POST https://localhost:7034/api/login/two-factor/send -H "Content-Type: application/json" \
  -d '{"challenge":"<handle>","method":"email"}'
# 204 No Content; 429 with Retry-After when asking again too soon
curl -k -X POST https://localhost:7034/api/login/two-factor -H "Content-Type: application/json" \
  -d '{"challenge":"<handle>","method":"email","code":"<code from the console>"}'
```

### 6. Turn 2FA off

Needs the password and a current code from an enrolled method:

```sh
curl -k -X POST https://localhost:7034/api/account/two-factor/disable \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"currentPassword":"Passw0rd!x","method":"authenticator","code":"123456"}'
```

### 7. Administrator reset

If a user loses access to every method, an administrator removes their second factor (`204`; `404` for an unknown
user). It also revokes the user's refresh tokens. `MapAdminUserApi("Admin")` maps it under the same policy as the rest of
the admin endpoints, so only users in the `Administrator` role can call it:

```sh
curl -k -X DELETE https://localhost:7034/api/admin/users/<userId>/two-factor -H "Authorization: Bearer <admin token>"
```

To leave it out, call `MapAdminUserApi(..., mapTwoFactorReset: false)`. To use another policy, call
`MapAdminTwoFactorApi<IdentityUser<int>>("YourPolicy")` yourself.

## Status codes

Endpoint | Success | Failures
--- | --- | ---
`POST /api/login` | `200`, or `202` when a second step is needed | `400`, `401`
`POST /api/login/two-factor` | `200` | `400` missing fields, `401` any other failure, `429`
`POST /api/login/two-factor/send` | `204` | `400`, `401`, `429` (with `Retry-After`)
`GET /api/account/two-factor` | `200` | `401`
`POST /api/account/two-factor/methods/{method}/setup` | `200` | `400`, `401`, `403`, `409` already enrolled, `423` locked, `429`
`POST /api/account/two-factor/methods/{method}/confirm` | `200` | `400`, `401`, `403`, `409`, `423`, `429`
`POST /api/account/two-factor/disable` | `200` | `400`, `401`, `403`, `409`, `423`, `429`
`DELETE /api/admin/users/{userId}/two-factor` | `204` | `401`, `403`, `404`

## Things to know

- **Behavior without `AddTwoFactor`:** nothing changes. No two-factor endpoints are mapped and login behaves as before.
- **Sessions:** turning 2FA on or off does not revoke JWTs or refresh tokens, and the library does not add security-stamp
  validation to sessions. Identity normally rotates the stamp on those changes, which invalidates stamp-bound codes. The
  admin reset does revoke refresh tokens.
- **Rate limiting:** the per-client limiter is in memory and shared by the login, send, setup, confirm and disable endpoints.
  Behind several instances, add a shared limiter at your gateway.
- **External logins:** by default a user with 2FA must also answer the local second step after an external login
  (`ExternalLoginPolicy.RequireWhenEnabled`). `TrustProvider` skips it, which is only appropriate when you trust the provider's own 2FA.
- **Code lifetime:** email codes can be accepted for up to about nine minutes. `UsedCodeRetention` must be at least that
  long, or startup fails.
- **Cleanup:** run `ITwoFactorCleanupService` on a schedule, as `TwoFactorCleanupWorker` does.
