# Registration

Self-service sign-up with email confirmation. A visitor submits an email address and password, receives a code by email, enters it, and is signed in.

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

Registration is two steps:

1. `POST register` creates the account **unconfirmed** and sends a code to the email address.
2. `POST register/verify` checks the code, confirms the email and returns the same session that [login](authentication-sessions.md) would.

Until the code is entered the account cannot sign in, because password login requires a confirmed email.

The endpoints give the same answer whether or not the address is already registered, so they cannot be used to find out who has an account.

If you create accounts yourself (an administrator adding a user, a data import), use the [administrator provisioning endpoint](user-and-role-management.md) instead. It creates a confirmed user and returns no token.

## Requirements and dependencies

- [Verification](verification.md): `AddVerificationServices`, a request store and a sender. Startup fails without them.
- A [session mechanism](authentication-sessions.md) ([JWT](jwt.md) or [cookie sessions](cookie-sessions.md)), because verification signs the user in.
- A [user mapper](identity-integration.md) (`AddDefaultUserMapper<TUserDto>()` or your own).
- Optional: [rate limiting](rate-limiting.md) (policies `Register`, `VerifyRegistration`, `ResendRegistration`), [authentication events](authentication-events.md) (`UserRegistered`).

## Quick start

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddVerificationServices(builder.Configuration)
    .AddEfStores<AppDbContext, IdentityUser<int>, IdentityRole<int>, int>()
    .AddDefaultUserMapper<IdentityUserDto<int>>()
    .UseJwt(JwtBearerDefaults.AuthenticationScheme, builder.Configuration, options => { /* signing key */ });

builder.Services.AddVerificationRequestStore<AppDbContext, int>();
builder.Services.AddScoped<IVerificationSender<IdentityUser<int>, int>, MyVerificationSender>();

// ...

app.MapGroup("api")
    .MapRegistrationApi<IdentityUser<int>, IdentityUserDto<int>, int>()   // POST register
    .MapVerificationApi<IdentityUser<int>, IdentityUserDto<int>, int>();  // POST register/verify, register/resend
```

Register and verify with HTTP:

```http
POST /api/register
Content-Type: application/json

{ "userInfo": { "email": "ada@example.com" }, "password": "S3cure!pass" }
```

```http
HTTP/1.1 202 Accepted

{ "data": { "message": "...", "verificationHandle": "Zk3...", "expiresAt": "2026-12-10T12:10:00Z" } }
```

```http
POST /api/register/verify
Content-Type: application/json

{ "verificationHandle": "Zk3...", "code": "482913" }
```

The second response is the same as a login response: the user and a token (JWT) or cookies (cookie sessions). See [Authentication sessions](authentication-sessions.md).

The two maps are separate on purpose. Map only `MapRegistrationApi` if you handle verification on another route or in another service. The registration map needs verification services and a sender because it starts the request.

A runnable version is in the [basic sample](../Samples/RuntimeApps.Authentication.Sample/) (codes printed to the console) and the [email verification sample](../Samples/RuntimeApps.Authentication.Sample.EmailVerification/) (MailKit).

## How it works

**Register** (`IRegistrationService.RegisterAsync`)

1. Requires an email and a password. The user name defaults to the email.
2. If `ValidatePasswordBeforeAccountLookup` is on (default), runs the password validators **first**. Otherwise a weak password would be rejected for a new address but accepted for a registered one, which would reveal which addresses exist.
3. Looks up the email.
   - **A confirmed account exists:** nothing is created or sent. The caller gets the standard `202` with a random handle that will never verify.
   - **An unconfirmed account exists:** it is reused. A new code is started for it, which invalidates the earlier ones. Only after the new request exists, the account takes **this** submission's password hash and security stamp, user name and phone number (see the [security note](#security-notes)). If the hourly send limit is hit, the account is left exactly as it was.
   - **No account:** a user is created with `EmailConfirmed = false` and the `UserRegistered` event is published (for created accounts only, so the events do not reveal existing addresses).
4. Starts a `Registration` verification to the email address. If the hourly send limit is hit, the standard `202` is returned and nothing is sent. If the account is changed or confirmed by someone else while this call runs, or the sender fails, the caller also gets the standard `202` with a handle that never verifies.
5. Returns `202` with `RegistrationVerificationResponse` (`message`, `verificationHandle`, `expiresAt`).

A duplicate-email or duplicate-user-name error from Identity (a race with another registration) is also answered with the standard `202`.

**Verify** (`IRegistrationService.VerifyAsync`)

1. Runs the [verification workflow](verification.md#how-it-works), which checks the handle and code and consumes the request atomically. The Registration handler sets `EmailConfirmed = true`.
2. Calls `IUserAccountService.CompleteRegistrationAsync`, which checks the account is confirmed, asks the [account status policy](account-status-and-session-revocation.md) (purpose `RegistrationCompletion`) and issues the session through the configured issuer.

**Resend** generates a new code for the same request. The old code stops working.

## Endpoints

All three are anonymous.

| Method and path | Mapped by | Purpose |
| --- | --- | --- |
| `POST register` | `MapRegistrationApi` | Create (or reuse and refresh) the pending account and send a code. |
| `POST register/verify` | `MapVerificationApi` | Confirm the email with the code and sign the user in. |
| `POST register/resend` | `MapVerificationApi` | Send a fresh code. |

### `POST register`

Body: `RegisterUserModel<TUserDto>`

```json
{ "userInfo": { "email": "ada@example.com" }, "password": "S3cure!pass" }
```

`userInfo` is your DTO type (`IdentityUserDto<TKey>` by default). The mapper turns it into a user.

| Status | Meaning |
| --- | --- |
| `202` | Accepted. Body is `Result<RegistrationVerificationResponse>` with `verificationHandle` and `expiresAt`. Returned for new, pending and already-confirmed addresses alike. |
| `400` | Missing user info, email or password, or the password fails the validators. The errors list the password rules. |
| `429` | Rate limit policy `Register` (per client address). |

### `POST register/verify`

Body: `{ "verificationHandle": "...", "code": "..." }`

| Status | Meaning |
| --- | --- |
| `200` | Verified. Body is `Result<UserDto, Token>`: the user and the session (a token, or cookies are set). |
| `400` | Wrong code, unknown, expired, used or locked request. One answer for all of them. |
| `403` | The code was right but the [account status policy](account-status-and-session-revocation.md) refuses the account. |
| `429` | Policy `VerifyRegistration` (subject: the handle). |

### `POST register/resend`

Body: `{ "verificationHandle": "..." }`

| Status | Meaning |
| --- | --- |
| `202` | New code sent. Same response shape as register. |
| `400` | The request cannot be resent (unknown, used, expired, or within the cooldown). |
| `429` | Policy `ResendRegistration` (subject: the handle), or the hourly send limit. |

Errors use the shapes in [API conventions](api-conventions.md).

## Notes for frontend developers

- A `202` from `register` does **not** mean an account was created or an email was sent. Show a neutral message ("If this address can be registered, we sent a code") and move to the code screen. Do not branch on anything that would reveal an existing account.
- Keep `verificationHandle` for the code screen and send it back with the code and with resend. See [Verification](verification.md#notes-for-frontend-developers).
- A user who registers twice before verifying gets a new code and the old one stops working. Tell them to use the latest email.
- A user who registers again **after** confirming gets the same `202` and no email. That user should use sign-in or [forgot password](forgot-password.md). Offer those links on the code screen ("Already have an account?").
- After `register/verify` succeeds you already have a session. Do not send the user to a login screen. Handle the response exactly as you handle login.
- `register/verify` returns `403` for an account that is confirmed but not allowed to sign in (for example disabled by your policy). Show a generic "this account can't sign in" message.
- Passwords are validated by the server (Identity rules from `AddValidators`). Read the `400` errors to show requirements, and do not duplicate the rules in the client.
- Cookie sessions: `register/verify` sets the cookies, and, unlike `login`, it does not check the request origin (see [Security notes](#security-notes)).

## Configuration

Registration has no options of its own. It uses [`VerificationOptions`](verification.md#configuration):

| Option | Effect on registration |
| --- | --- |
| `ValidatePasswordBeforeAccountLookup` | Password policy runs before the account lookup (default `true`). Turning it off means a weak password is accepted (`202`) for an already-registered address and rejected (`400`) for a new one, which leaks existence. Leave it on. |
| `CodeLength`, `CodeLifetime` | The code the user receives. |
| `MaximumFailedAttempts` | Wrong codes before the request locks. |
| `ResendCooldown`, `MaximumSendsPerHour` | Limits on sends to one address. |

Password rules come from Identity (`AddValidators(options => ...)`, see [Identity integration](identity-integration.md)).

## Account status

`register/verify` asks the [account status policy](account-status-and-session-revocation.md) with the purpose `RegistrationCompletion`, after the email is confirmed and before a session is issued. A refusal returns `403` and publishes `AccountStatusDenied`.

## Extensibility

| Interface | What it does |
| --- | --- |
| `IRegistrationService<TUser, TKey>` | `RegisterAsync`, `VerifyAsync`, `ResendAsync`. Replace it to change the flow. |
| `IVerificationSender<TUser, TKey>` | Delivers the code. You provide it. See [Verification](verification.md#extensibility). |
| `IUserMapper<TUser, TUserDto>` | Turns the request DTO into a user and the user into the response DTO. Use it to add your own profile fields. See [Identity integration](identity-integration.md). |
| `IVerificationPurposeHandler<TUser, TKey>` | Replace the Registration handler to run extra work when the email is confirmed (for example create a profile). |
| `IAccountStatusPolicy<TUser>` | Decide who may complete registration. |

Register replacements before the library's `Add*` call. See [Extensibility](extensibility.md).

## Security notes

- **Pre-registration of an address.** An address can have an account that is **not yet confirmed**, created by someone who does not own the mailbox. Each `register` for that address starts a new verification, which invalidates the codes sent before it, and then replaces the account's password hash and security stamp, user name and phone number with the latest submission. Whoever confirms the address therefore holds the password they submitted last, and a password that an earlier caller chose no longer works. The write that replaces the data is conditional on the account being unchanged (Identity's concurrency stamp, which the EF store enforces), so two overlapping registrations cannot both write; the loser receives the standard `202` with a handle that never verifies. **A custom user store must enforce the concurrency stamp** for this guarantee to hold. Unconfirmed accounts that an earlier version created keep their old password until someone registers the address again, so delete such accounts when you upgrade. The library still has no cleanup for accounts that never confirm.
- **No cross-site check on `register/verify`.** The origin check that protects `login` in cookie mode does not run on the anonymous registration endpoints. In cookie mode, `register/verify` establishes a session, so a page on another site could submit a handle and code that the attacker holds and sign the visitor in to the attacker's account. The attacker needs a code for an address they control, which they can obtain. This is a known issue and is tracked. Until it is changed, prefer a bearer-token client for registration, or require the verify call to come from your own origin at the proxy. See [Cookie sessions](cookie-sessions.md) and [Security](security.md).
- **No enumeration.** Status, body shape and handle format of the confirmed and unknown cases are made alike (with the password-first validation). The new-address path does more work (it creates an account and sends mail), so response **time** can differ. Rate limiting reduces what a caller can learn from it. Sends to a confirmed address are not made at all.
- **A failing sender is not visible to the caller.** If starting the verification or sending the message throws (other than a cancelled request), the service logs the error (without the code or the address) and answers the standard `202` with a handle that never verifies, the same as for a confirmed address. The caller never learns that delivery failed, so **monitor the error log** for `Registration verification could not be started or delivered.` and alert on it. A pending account keeps its data when this happens, because no code was delivered for the failed request.
- **Brute force.** One request locks after `MaximumFailedAttempts` wrong codes. Add [rate limiting](rate-limiting.md) for `register` (it hashes a password and sends mail) and for the verify and resend endpoints.
- **Unconfirmed accounts accumulate.** Nothing removes accounts that never confirm. Schedule your own cleanup, and treat unconfirmed addresses as unowned.
- **Never put codes in logs.** See [Verification](verification.md#security-notes).

## Related

- [Verification](verification.md), the engine
- [Forgot password](forgot-password.md) for users who already have an account
- [Authentication sessions](authentication-sessions.md), [JWT](jwt.md), [Cookie sessions](cookie-sessions.md)
- [User and role management](user-and-role-management.md) for administrator-created accounts
- [API conventions](api-conventions.md), [Security](security.md)
