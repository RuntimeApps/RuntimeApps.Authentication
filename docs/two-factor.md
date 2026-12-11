# Two-factor authentication

A second step at sign-in. After the first factor (password or external provider) succeeds, the API returns a short-lived **challenge** instead of a session. The client completes it with a code from an authenticator app, or from a code the server delivers by email or SMS, and only then gets the session.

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

| Part | What it is |
| --- | --- |
| Method | A way to answer: `authenticator` (built in, TOTP app) or your own (`email`, `sms`, ...). A method only says "can this user use me" and "is this code valid". |
| Challenge | A pending second step, created after the first factor. Single use, expires (default 5 minutes), counts wrong attempts. The client holds an opaque handle. The server stores only its SHA-256 hash. |
| Enrollment | The user sets up a method while signed in, with fresh proof and a confirming code. |
| Status | Whether two-factor is on for the account and which methods are enrolled. |

The framework owns every security rule around a method: attempt counting, lockout, replay protection, challenge single use, send throttling and session issue. A method must not re-implement them.

There are **no recovery codes**. The recovery path for a user who lost their device is an administrator's reset (`DELETE admin/users/{userId}/two-factor`).

## Requirements and dependencies

- `AddTwoFactor` with an **issuer** (the name shown in authenticator apps).
- A **challenge store**. The [Entity Framework Core](entity-framework.md) package provides one (`AddTwoFactorChallengeStore`), with two tables.
- A session mechanism ([JWT](jwt.md) or [cookie sessions](cookie-sessions.md)). The second step issues it.
- For email or SMS methods: a **delivery implementation** (your `CodeDeliveryTwoFactorMethod`) and an Identity token provider that generates the codes.
- Optional: [rate limiting](rate-limiting.md), [authentication events](authentication-events.md), [external login](external-login.md) (the second step can follow a provider login), [session revocation](account-status-and-session-revocation.md).
- A **scheduled cleanup** of expired challenges. The library does not run it.

The application **refuses to start** if two-factor options are invalid, the store is missing, a method name is invalid or duplicated, or a delivery method's token provider is not registered.

## Quick start

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddEfStores<AppDbContext, IdentityUser<int>, IdentityRole<int>, int>()
    .AddDefaultUserMapper<IdentityUserDto<int>>()
    .UseJwt(JwtBearerDefaults.AuthenticationScheme, builder.Configuration, options => { /* signing key */ })
    .AddTwoFactor(builder.Configuration, options => options.Issuer = "My Application")   // the authenticator app is built in
    // Optional: email codes. The token provider generates and checks them.
    .AddTwoFactorMethod<EmailTwoFactorMethod, EmailTokenProvider<IdentityUser<int>>>(TokenOptions.DefaultEmailProvider);

builder.Services.AddTwoFactorChallengeStore<AppDbContext, int>();
builder.Services.AddHostedService<TwoFactorCleanupWorker>();   // you write it; see Cleaning up
```

Add the entities to your `DbContext`, then create a migration:

```cs
protected override void OnModelCreating(ModelBuilder modelBuilder) {
    base.OnModelCreating(modelBuilder);
    modelBuilder.AddTwoFactorChallengeEntity<int>();   // AuthenticationTwoFactorChallenges, AuthenticationTwoFactorUsedCodes
}
```

Map the endpoints. Login and the second step are in the authentication group, and setup is in the account group. Both appear automatically once two-factor is registered:

```cs
app.MapGroup("api").MapAuthenticationApi<IdentityUser<int>, IdentityUserDto<int>, int>();                 // login, login/two-factor, login/two-factor/send
app.MapGroup("api/account").MapAccountManagementApi<IdentityUser<int>, IdentityUserDto<int>, int>();       // two-factor status, setup, confirm, disable
app.MapGroup("api").MapAdminUserApi<IdentityUser<int>, IdentityUserDto<int>, int>("Admin");                // DELETE admin/users/{id}/two-factor
```

An email method is a small class. The base class does the rest:

```cs
public sealed class EmailTwoFactorMethod(
    IUserTwoFactorManager<IdentityUser<int>> twoFactorManager,
    IUserTokenManager<IdentityUser<int>> tokenManager)
    : CodeDeliveryTwoFactorMethod<IdentityUser<int>>(twoFactorManager, tokenManager) {

    public override string Name => "email";
    public override string TokenProvider => TokenOptions.DefaultEmailProvider;   // must match the provider name above

    protected override Task<bool> IsDestinationConfirmedAsync(IdentityUser<int> user, CancellationToken ct) =>
        Task.FromResult(user.EmailConfirmed && !string.IsNullOrWhiteSpace(user.Email));

    protected override Task DeliverAsync(IdentityUser<int> user, string code, CancellationToken ct) =>
        mail.SendAsync(user.Email, "Your sign-in code", code, ct);   // never log the code
}
```

See the [two-factor sample](../Samples/RuntimeApps.Authentication.Sample.TwoFactor/) (codes printed to the console, development only) and the [email verification sample](../Samples/RuntimeApps.Authentication.Sample.EmailVerification/) (MailKit). `AddTwoFactor` has two forms:

| Overload | Behavior |
| --- | --- |
| `AddTwoFactor(Action<TwoFactorOptions> configure)` | Code only. |
| `AddTwoFactor(IConfiguration, Action<TwoFactorOptions> configure = null)` | Binds `Authentication:TwoFactor`, then runs `configure`. |

## How it works

### Sign in

1. **First factor.** Password login (or [external login](external-login.md)) succeeds and the [account status policy](account-status-and-session-revocation.md) allows the account.
2. If the user has two-factor on, the service lists the methods the user has **enrolled** and creates a challenge. The response is **`202`** with the challenge handle, its expiry and the method list. No session is issued.
3. For a **delivery** method (email, SMS) the client asks for a code: `POST login/two-factor/send`. For the authenticator app the user just reads the code from the app.
4. The client sends the challenge, the method and the code: `POST login/two-factor`.
5. The service checks, in this order:
   1. The challenge exists, is pending and has not expired.
   2. **An attempt is reserved**, before the code is checked, so parallel guesses cannot exceed the limit.
   3. The account is eligible (`TwoFactor` purpose of the status policy).
   4. The method exists and the user has enrolled it, and the code is well formed.
   5. The method accepts the code. A wrong code counts toward **Identity lockout**.
   6. The code has not been used before. A correct code that was already accepted is a **replay**. It counts like a wrong code. Accepted codes are remembered for `UsedCodeRetention`.
   7. The challenge is consumed (once), the failed-access count is reset and the session is issued.
6. Every failure is the same `401 authentication_failed`.

A user who has two-factor on but no enrolled method (for example an administrator removed the method) gets a challenge with an **empty method list**, so they cannot sign in until an administrator resets two-factor. That is the safe default. `NoEnrolledMethodBehavior = AllowSignIn` changes it, at the cost of weakening two-factor.

### Set up

Setup runs for the signed-in user:

1. `POST two-factor/methods/{method}/setup`. Needs fresh proof ([re-authentication](account-management.md#re-authentication)). Returns the data the client needs, for the authenticator a shared key and an `otpauth://` URI, and for a delivery method it sends a code and returns nothing secret. The response is not cacheable.
2. `POST two-factor/methods/{method}/confirm` with a code from the new method. Two-factor is switched on, the method counts as enrolled, and the code is recorded as used.

Rules:

- While two-factor is **off**, any registered method can be set up.
- While it is **on**, only a **delivery** method can be added, and only together with a current code from a method the user already has (`currentMethod` and `currentCode`). A stolen password or session alone cannot add a second factor that the attacker controls. The authenticator cannot be set up again while enabled, because that would rotate the key.
- Starting a setup does not enable anything until the code is confirmed. An abandoned setup does not count as enrolled, and its stored data is cleared when two-factor is enabled.

### Turn off

`POST two-factor/disable` needs fresh proof and a **current code** from an enrolled method. Wrong or replayed codes count toward lockout. Every method clears its stored enrollment, and the authenticator key is rotated. Disabling does not end sessions.

### Administrator reset

`DELETE admin/users/{userId}/two-factor` switches two-factor off, clears every method's enrollment (the authenticator key is rotated) and ends all the user's sessions, because a reset is usually run on an account that may be compromised. It works on a locked-out account, is idempotent, and returns no token or secret.

## Endpoints

### Sign-in endpoints (anonymous)

Mapped by `MapAuthenticationApi` when `AddTwoFactor` is registered. In cookie mode they check the request origin.

**`POST login`, `POST login/external`**: the first step. When a second step is needed they answer **`202`** with:

```json
{
  "requiresTwoFactor": true,
  "twoFactorChallenge": "Zk3...",
  "expiresAt": "2026-12-10T12:05:00Z",
  "methods": [ { "name": "authenticator", "requiresSend": false }, { "name": "email", "requiresSend": true } ]
}
```

**`POST login/two-factor`**

Body (`TwoFactorLoginModel`): `{ "challenge": "...", "method": "authenticator", "code": "123456" }`. All three required.

| Status | Meaning |
| --- | --- |
| `200` | The session, as for password login (`Result<UserDto, Token>`). |
| `400` | A field is missing. |
| `401` | `authentication_failed`: wrong or replayed code, unknown, expired, used or locked challenge, unknown or unenrolled method, refused account. One answer for all. |
| `429` | Rate limit policy `TwoFactorLogin` (per client address and per challenge). |

**`POST login/two-factor/send`**

Body (`TwoFactorSendModel`): `{ "challenge": "...", "method": "email" }`. Delivers a fresh code through a delivery method.

| Status | Meaning |
| --- | --- |
| `204` | A code was handed to the delivery channel. |
| `400` | A field is missing. |
| `401` | The challenge, method or account is not eligible. No reason is given. |
| `429` | A send limit applies, with a `Retry-After` of `SendCooldown`. Also policy `TwoFactorSend`. |

Sending does not count as an attempt. A delivery spends its reservation even if the delivery fails, so a failing provider cannot be used to get around the limits.

### Account endpoints (signed-in user)

Mapped by `MapAccountManagementApi` when `AddTwoFactor` is registered. All use rate limit policy `TwoFactorManagement` (per account).

| Method and path | Purpose |
| --- | --- |
| `GET two-factor` | Status: `{ "enabled": true, "methods": [ { "name", "requiresSend", "enrolled" } ] }`. No secrets. |
| `POST two-factor/methods/{method}/setup` | Start setup. Body (`TwoFactorSetupModel`): `currentPassword` **or** `reauthenticationProvider` + `reauthenticationToken`, plus `currentMethod` and `currentCode` when two-factor is already on. |
| `POST two-factor/methods/{method}/confirm` | Finish setup. Body: `{ "code": "..." }`. |
| `POST two-factor/disable` | Turn off. Body (`TwoFactorDisableModel`): `method`, `code`, plus re-authentication. |

| Status | Meaning |
| --- | --- |
| `200` | Success. Setup returns the enrollment data (`{ "method", "properties": { "sharedKey", "authenticatorUri" } }`, with `Cache-Control: no-store`). Confirm and disable return the new status. |
| `400` | Unknown method, the method is not available for the account (for example no confirmed email), a missing current code, or an incorrect code. |
| `401`, `403` | Not signed in, **or** failed re-authentication, or an incorrect current code. |
| `409` | Setting up the authenticator while two-factor is on, a method that is already enrolled, or disabling when two-factor is not enabled. |
| `423` | The account is locked out. |
| `429` | Policy `TwoFactorManagement`. |

### Administrator endpoint

`DELETE admin/users/{userId}/two-factor`: mapped by `MapAdminUserApi` (pass `mapTwoFactorReset: false` to leave it out and use `MapAdminTwoFactorApi(policy)` in a different group, never both). Role `Administrator` or the named policy.

| Status | Meaning |
| --- | --- |
| `204` | Reset (also when the account had no two-factor). |
| `401`, `403` | Not signed in, or not allowed. |
| `404` | Unknown user. |

## Notes for frontend developers

- **Handle the `202`.** After `login` or `login/external`, a `202` means "second step". Keep the `twoFactorChallenge` (in memory, not in storage that outlives the page) and show the methods from `methods`.
- **Method picker.** `requiresSend: true` means call `login/two-factor/send` first and tell the user a code was sent. `false` means the user reads it from an app. Offer the first method by default.
- **Do not auto-retry** `login/two-factor`. Each wrong code uses one of the challenge's attempts (default 5) **and** counts toward account lockout. When you get a `401`, ask the user to check the code, and after a few failures send them back to the password step.
- **A challenge is single-use and short-lived** (default 5 minutes). On `401` after a long wait, start again from the first step. Show the `expiresAt` countdown.
- **Resend** is limited per challenge (default 3 sends, 30 s apart) and per user (10 s). Disable the button for `SendCooldown` and handle `429`.
- **Setup flow for an authenticator app:** call `setup`, show `properties.authenticatorUri` as a QR code (and `sharedKey` for manual entry), ask for the first code, call `confirm`. Never store or log the key or the URI. The setup response is `no-store`.
- Setup and disable ask for the password (or a fresh provider token). Remember that a wrong password counts toward lockout, so do not loop.
- Use `GET two-factor` to draw the security page. A `404` on the route means two-factor is not registered, so hide the section.
- **No recovery codes.** Tell users that losing the device means contacting an administrator.
- Disabling or enabling does **not** sign the user out. A reset by an administrator does.

## Configuration

`TwoFactorOptions`, section `Authentication:TwoFactor`:

| Option | Default | Effect |
| --- | --- | --- |
| `Issuer` | none | **Required.** Name shown in authenticator apps. At most 100 characters, no `:`, no control characters. |
| `ChallengeLifetime` | 5 minutes | How long a challenge is valid. 30 seconds to 15 minutes. |
| `MaxAttemptsPerChallenge` | 5 | Wrong or replayed codes before the challenge is dead. 1 to 10. |
| `MaxPendingChallengesPerUser` | 5 | Unconsumed challenges kept per user. The oldest is superseded when exceeded. 1 to 20. |
| `UsedCodeRetention` | 10 minutes | How long an accepted code is remembered so it cannot be replayed. At least 3 minutes (Identity accepts an authenticator code for about 150 seconds), at most 1 day. Raise it for delivery codes that live longer. |
| `NoEnrolledMethodBehavior` | `RequireTwoFactor` | A user with two-factor on and no enrolled method: `RequireTwoFactor` fails closed (empty method list). `AllowSignIn` signs in with the password alone. |
| `ExternalLoginPolicy` | `RequireWhenEnabled` | After an [external login](external-login.md), users with two-factor still answer a challenge. `TrustProvider` skips it, so whoever controls the provider account bypasses the local second factor. |
| `MaxSendsPerChallenge` | 3 | Code deliveries per challenge. 1 to 10. |
| `SendCooldown` | 30 seconds | Minimum time between two deliveries for a challenge. 5 seconds to 10 minutes. |
| `UserSendCooldown` | 10 seconds | Minimum time between deliveries for one user across challenges, so repeated logins cannot flood an inbox. Zero turns it off. Up to 10 minutes. |
| `CleanupRetention` | 1 hour | How long after expiry a challenge row is kept before cleanup may delete it. Up to 30 days. |
| `CleanupBatchSize` | 1000 | Rows deleted per cleanup call. 1 to 10,000. |

```json
{
  "Authentication": {
    "TwoFactor": {
      "Issuer": "My Application",
      "ChallengeLifetime": "00:03:00",
      "MaxAttemptsPerChallenge": 3
    }
  }
}
```

**Delivery methods and retention.** A delivery method declares `CodeValidity` (default nine minutes, which covers Identity's email and phone providers). Startup fails if `UsedCodeRetention` is shorter than the validity of a registered method, because a code could be replayed.

### Cleaning up

Expired challenges and old used-code records are not removed by themselves. `ITwoFactorCleanupService<TKey>.CleanupAsync` deletes at most one batch and returns the count. Repeat until it returns less than `CleanupBatchSize`. Schedule it like the [refresh token cleanup](refresh-tokens.md#cleaning-up). The [two-factor sample](../Samples/RuntimeApps.Authentication.Sample.TwoFactor/) has a `TwoFactorCleanupWorker`.

## Account status

The second step asks the [account status policy](account-status-and-session-revocation.md) with the purpose `TwoFactor`, both when a code is checked and when one is sent. A refusal is answered with the same `401` as a wrong code and publishes `LoginFailed` with the reason `account_denied`.

## Extensibility

| Interface | What it does | Default |
| --- | --- | --- |
| `ITwoFactorMethod<TUser>` | A method: `Name`, `IsDeliveryBased`, `IsEnrolledAsync`, `CanEnrollAsync`, `BeginEnrollmentAsync`, `ConfirmEnrollmentAsync`, `ClearEnrollmentAsync`, `SendChallengeAsync`, `NormalizeCode`, `VerifyAsync`. Names match `^[a-z][a-z0-9_-]{0,31}$`. | `authenticator` |
| `CodeDeliveryTwoFactorMethod<TUser>` | Base class for email and SMS. You supply `Name`, `TokenProvider`, `IsDestinationConfirmedAsync` and `DeliverAsync` (and optionally `CodeValidity`, `CodeLength`). | none |
| `ITwoFactorLoginService<TUser>` | The login steps: `BeginAsync`, `BeginExternalAsync`, `SendCodeAsync`, `CompleteAsync`. | `TwoFactorLoginService` |
| `ITwoFactorManagementService<TUser>` | Status, setup, confirm, disable and administrator reset. | `TwoFactorManagementService` |
| `ITwoFactorChallengeStore<TKey>` | Challenge persistence. Every state change must be atomic: reserve an attempt, reserve a send, consume, mark a code used. | EF Core store |
| `ITwoFactorCodeHasher` | The value stored in the used-code ledger. Deterministic, at most 64 characters, different for different user, method or code. | SHA-256. Replace it, for example with a keyed hash, by registering yours before `AddTwoFactor`. |
| `ITwoFactorCleanupService<TKey>` | Deletes expired rows. | `TwoFactorCleanupService` |

A method must not log codes or keys. It does not count attempts, lock accounts or prevent replays. The framework does, and doing it twice breaks the limits.

`AddTwoFactorMethod<TMethod>()` registers a method that already has its token provider, and `AddTwoFactorMethod<TMethod, TProvider>(providerName)` also registers an Identity token provider by name. See [Extensibility](extensibility.md).

## Security notes

- **Second factor, not a replacement.** The challenge exists only after the first factor passed, and it holds no session. A guessed challenge handle (32 random bytes, stored hashed) gets an attacker nothing without a code.
- **Guessing is limited three times:** per challenge (`MaxAttemptsPerChallenge`), per account (Identity lockout counts each wrong code) and per client or challenge (rate limiting). Keep [rate limiting](rate-limiting.md) on for `TwoFactorLogin` and `TwoFactorSend`.
- **Replay protection.** An accepted code is recorded (hashed with the user, the method and the normalized code) until `UsedCodeRetention` passes. A used code fails and counts as a wrong one.
- **Everything fails the same way.** The client cannot tell a wrong code from an expired challenge, an unknown method or a refused account.
- **Setup is guarded.** Adding or removing a factor needs fresh proof plus a current code, so a stolen session or a leaked password alone cannot change the second factor.
- **Fail closed.** The default for a user with two-factor on and no enrolled method is no sign-in. `AllowSignIn` and `ExternalLoginPolicy.TrustProvider` weaken two-factor on purpose. Choose them only when you accept that.
- **Delivery methods are only as strong as the channel.** An email second factor is as secure as the mailbox. If the mailbox is also the password-reset channel ([Forgot password](forgot-password.md)), an attacker who controls the mailbox gets both the reset and the second factor. Prefer the authenticator app for sensitive accounts.
- **Forgot password does not ask for the second factor.** A password reset ends all sessions, but the next sign-in still needs the second factor.
- **Secrets.** The authenticator key is stored by Identity in the user store. Protect your user table. The setup response carries it once and is `no-store`.
- **Cleanup.** Without a cleanup job the challenge and used-code tables grow without bound.
- **Reset is powerful.** Anyone who passes the administrator policy can strip two-factor from any account. Use a dedicated, narrow policy and alert on the `TwoFactorReset` event.
- **Identity details.** Identity's own check that resets the failed-access count after a correct password does not know about library methods. The library's sign-in manager keeps the count when the second step is required, so wrong second-factor codes still reach lockout.

## Related

- [Authentication sessions](authentication-sessions.md) for login and the `202` continuation
- [External login](external-login.md) and `ExternalLoginPolicy`
- [Account management](account-management.md), including re-authentication
- [Account status and session revocation](account-status-and-session-revocation.md)
- [Entity Framework Core](entity-framework.md) for the challenge store and tables
- [Rate limiting](rate-limiting.md), [Authentication events](authentication-events.md)
- [Security](security.md), [Extensibility](extensibility.md)
