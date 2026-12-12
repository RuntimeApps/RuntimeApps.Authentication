# Verification

The shared engine behind registration, password recovery and email change. It issues a short-lived, single-use code for a request, sends it to a destination you control through a sender you provide, and checks it when the client sends it back.

You rarely call it directly. You register it once, provide a store and a sender, and the [registration](registration.md), [forgot password](forgot-password.md) and [email change](email-change.md) features use it.

## Contents

- [Overview](#overview)
- [Requirements and dependencies](#requirements-and-dependencies)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Endpoints](#endpoints)
- [Notes for frontend developers](#notes-for-frontend-developers)
- [Configuration](#configuration)
- [Extensibility](#extensibility)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

A verification **request** records that "this account wants to do *this* (the purpose) through *that* channel to *this* destination". The workflow gives the client an opaque **handle**, sends the user a **code**, and completes the purpose only when the client returns the matching handle and code.

| Concept | Meaning |
| --- | --- |
| Purpose (`VerificationPurpose`) | What the request is for: `Registration`, `PasswordReset`, `TwoFactor`, `EmailChange`, `PhoneChange`, `Custom`. |
| Channel (`VerificationChannel`) | How the code travels: `Email`, `Sms`, `Authenticator`, `Custom`. |
| Handle | An opaque 32-byte random value given to the client. The server stores only its SHA-256 hash, never the value and never an internal request id. |
| Code | What the user types (digits by default) or, for a link, a token. Sent to the destination, never returned by the API. |
| Status (`VerificationRequestStatus`) | `Pending`, `Completed`, `Locked`, `Expired`, `Superseded`. |

What the engine guarantees:

- A code is bound to its request, user, purpose, channel and destination. It cannot be used for anything else.
- A code works **once**. Completion is an atomic compare-and-set in the store, so two parallel requests cannot both succeed.
- A resend creates a **new** code and the previous one stops working.
- Wrong codes are counted. After `MaximumFailedAttempts` the request is locked.
- Sends are limited per destination per hour, and resends have a cooldown.

## Requirements and dependencies

- `AddVerificationServices` on the builder. It also sets `RequireConfirmedEmail = true` for Identity and registers ASP.NET Core Data Protection.
- A **request store**, `IVerificationRequestStore<TKey>`. The [Entity Framework Core](entity-framework.md) package provides one.
- A **sender**, `IVerificationSender<TUser, TKey>`. The library does not send mail or SMS. You write the sender, and the samples show how.
- A persistent, shared **Data Protection key ring** in production. See [Security notes](#security-notes).
- A purpose feature that uses it: [registration](registration.md), [forgot password](forgot-password.md) or [email change](email-change.md).

The application **refuses to start** if the store, the sender or the workflow service is missing, so a half-configured system cannot run.

## Quick start

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddVerificationServices(builder.Configuration)      // binds "Authentication:Verification"
    .AddEfStores<AppDbContext, IdentityUser<int>, IdentityRole<int>, int>()
    // ... session, mapper, etc.
    ;

// 1. The store (EF Core).
builder.Services.AddVerificationRequestStore<AppDbContext, int>();

// 2. The sender. Yours.
builder.Services.AddScoped<IVerificationSender<IdentityUser<int>, int>, MyVerificationSender>();
```

Add the entities to your `DbContext`, then create a migration:

```cs
protected override void OnModelCreating(ModelBuilder modelBuilder) {
    base.OnModelCreating(modelBuilder);
    modelBuilder.AddVerificationRequestEntity<int>();   // tables AuthenticationVerificationRequests and AuthenticationVerificationSends
}
```

A minimal sender:

```cs
public sealed class MyVerificationSender(IEmailService email)
    : IVerificationSender<IdentityUser<int>, int> {

    public Task SendAsync(
        VerificationCodeContext<IdentityUser<int>, int> context,
        string code,
        DateTimeOffset expiresAt,
        CancellationToken cancellationToken = default) {

        // Purpose and Channel tell you which message to write.
        // For a password-reset link, use context.CreateVerificationUrl(code) instead of the bare code.
        return email.SendAsync(context.Destination, "Your verification code", $"Code: {code}", cancellationToken);
    }
}
```

`AddVerificationServices` has two forms:

| Overload | Behavior |
| --- | --- |
| `AddVerificationServices(IConfiguration, Action<VerificationOptions> configure = null)` | Binds `Authentication:Verification`, then runs `configure`. |
| `AddVerificationServices(Action<VerificationOptions> configure = null)` | Code only. |

For a runnable setup, see the [basic sample](../Samples/RuntimeApps.Authentication.Sample/), which prints codes to the console (development only), and the [email verification sample](../Samples/RuntimeApps.Authentication.Sample.EmailVerification/), which sends mail with MailKit. The MailKit sender lives in the sample, not in the NuGet package. Copy it and adapt it.

## How it works

`VerificationWorkflowService<TUser, TKey>` runs four operations. Features call them; you normally do not.

**Start**

1. Checks the hourly send limit for the destination and creates a `Pending` request in one atomic store call. If the limit is reached it returns `VerificationRateLimited`.
2. Asks the purpose handler for the credential. A handler may supply its own (for example an Identity reset token for a link). Otherwise `IVerificationCodeGenerator` makes a random numeric code of `CodeLength` digits.
3. Asks `IVerificationCodeVerifier` for the stored *verifier* of that code. The default verifier protects a payload with Data Protection.
4. Calls `IVerificationSender.SendAsync`.
5. Returns the handle and the expiry time.

**Resend** generates a new code, bumps the request's `CodeVersion` (the old code can no longer match), and sends it. A cooldown (`ResendCooldown`) and the hourly cap apply.

**Check** validates a handle and code **without consuming** it. [Email change](email-change.md) and [forgot password](forgot-password.md) use it to run their own checks (who started this request, does the new password pass the validators) before the code is spent, so a bad attempt does not burn a good request.

**Verify**

1. Finds the request by the hash of the handle. Rejects it if it is not pending, has another purpose or channel, or has expired.
2. Checks the code. A wrong code increments the failed-attempt counter. At `MaximumFailedAttempts` the request becomes `Locked`.
3. Consumes the request with an atomic compare-and-set (`TryConsumeAsync`), so only one caller wins a race.
4. Runs the purpose handler's `CompleteAsync` (confirm the email, change the email, and so on).

**Errors.** The workflow reports these codes (`VerificationErrorCodes`). Features usually map them to a deliberately vague public answer:

| Code | Meaning |
| --- | --- |
| `InvalidVerificationHandle` | The handle is malformed or empty. |
| `InvalidVerificationCode` | The code is wrong or malformed. |
| `VerificationRequestUnavailable` | Unknown, expired, used, locked or superseded. Deliberately one answer for all of them. |
| `VerificationResendUnavailable` | The request cannot be resent now (cooldown, state). |
| `VerificationRateLimited` | Too many sends to this destination. |
| `VerificationDestinationChanged` | The destination no longer matches the one the code was bound to. |
| `VerificationCodeGenerationFailed` | The generator or handler could not produce a credential. |

### Purpose handlers

Each purpose has an `IVerificationPurposeHandler<TUser, TKey>` that tells the engine what is special about it.

| Member | Meaning |
| --- | --- |
| `Purpose` | The purpose it serves. |
| `SupersedesOtherPendingRequests` | Starting a new request replaces older pending ones for the same user and channel. |
| `IsRequestCurrent` | Whether a request still makes sense when it is verified (for example the email has not already changed). |
| `CreateCredentialAsync` | Supplies the credential instead of the random code (used for reset links). |
| `GetDelivery` | A `VerificationDelivery` that tells the sender how to present it: `TokenType` (`Code` or `Link`), `IncludeHandle`, `FrontendUrl`. |
| `CompleteAsync` | What happens when verification succeeds. |

Built in:

| Handler | `CompleteAsync` | Notes |
| --- | --- | --- |
| Registration | Sets `EmailConfirmed = true`. | See [Registration](registration.md). |
| PasswordReset | Does not change the user. Reset runs separately, after the code is consumed. | Requires a confirmed email. In link mode the credential is an Identity reset token. |
| EmailChange | Changes the email through Identity `ChangeEmailAsync`. | Supersedes other pending changes. The username follows when it equaled the old email. A duplicate address is reported as "unavailable". |

A purpose with no handler (`Custom`, `TwoFactor`, `PhoneChange`) falls back to a handler that only saves the user. Register your own handler to give it meaning.

## Endpoints

The engine adds no endpoints of its own. The features on top of it do:

| Feature | Endpoints |
| --- | --- |
| [Registration](registration.md) | `POST register/verify`, `POST register/resend` (through `MapVerificationApi`) |
| [Forgot password](forgot-password.md) | `POST forgot-password`, `POST reset-password` |
| [Email change](email-change.md) | `POST email/change`, `POST email/change/verify`, `POST email/change/resend` |

## Notes for frontend developers

These apply to every flow that uses a verification code.

- **Keep the handle.** The first response gives you a `verificationHandle`. Hold it in memory (or `sessionStorage`) on the verify screen and send it back with the code. It identifies the request without exposing any id.
- **The handle is not proof that an account exists.** For anonymous flows (register, forgot password) the server returns a handle even when nothing was sent, so that the answer is the same either way. Never tell the user "we sent you a code" as a fact. Say "if the address is valid, a code was sent".
- **Show the expiry.** `expiresAt` is the time of the code. After it passes, offer "send a new code".
- **Resend.** Call the resend endpoint, not start again. The old code stops working, so say so in the UI. Respect `429`, and disable the button for `ResendCooldown` (default 60 s).
- **Failed attempts are limited.** After a few wrong codes (default 5) the request is locked and only a fresh start helps. Do not retry automatically.
- **Do not log or store codes.** Do not put a code or handle in query strings; for links the library puts both in the URL **fragment** (`#handle=...&token=...`), which browsers do not send to servers.
- Treat all verification failures as "the code is wrong or expired". The API intentionally gives no more detail.

## Configuration

`VerificationOptions`, section `Authentication:Verification`:

| Option | Default | Effect |
| --- | --- | --- |
| `ValidatePasswordBeforeAccountLookup` | `true` | Registration runs the password policy before it looks up the account, so the response does not depend on whether the account exists. |
| `CodeLength` | 6 | Number of digits in a generated code. 4 to 12. |
| `CodeLifetime` | 10 minutes | How long a code is valid. |
| `MaximumFailedAttempts` | 5 | Wrong codes before the request is locked. |
| `ResendCooldown` | 60 seconds | Minimum time between sends for one request. |
| `MaximumSendsPerHour` | 5 | Sends per destination per hour, across starts and resends. |
| `RequireEmailVerificationForExternalLogins` | `false` | An external login whose account has an unconfirmed email must first complete email verification (a registration-purpose request is started and the sign-in does not complete until it is verified). Off by default, because the provider has already vouched for the address. See [External login](external-login.md). |

```json
{
  "Authentication": {
    "Verification": {
      "CodeLength": 8,
      "CodeLifetime": "00:05:00",
      "MaximumFailedAttempts": 3
    }
  }
}
```

A 6-digit code has a million values and the default limit is 5 guesses, so one request is guessed with a probability of about 5 in 1,000,000. Lowering `CodeLength` or raising `MaximumFailedAttempts` changes that arithmetic. Keep `CodeLifetime` short.

## Extensibility

| Interface | What it does | Default |
| --- | --- | --- |
| `IVerificationSender<TUser, TKey>` | Delivers the code. **You must provide it.** | None. Startup fails without it. |
| `IVerificationRequestStore<TKey>` | Persists requests and sends. Every state change must be atomic (conditional update or transaction): create with send limit, set verifier, resend, increment failed attempts, consume, supersede. | EF Core store. |
| `IVerificationWorkflowService<TUser, TKey>` | The start, resend, check and verify operations above. | `VerificationWorkflowService`. |
| `IVerificationCodeGenerator<TUser, TKey>` | Produces the code. | Random digits of `CodeLength`. |
| `IVerificationCodeVerifier<TKey>` | Turns a code into a stored verifier and checks a submitted code against it. | Data Protection verifier. |
| `IVerificationPurposeHandler<TUser, TKey>` | Purpose-specific rules and completion. | Registration, PasswordReset, EmailChange. |

Register your own implementation **before** `AddVerificationServices` to replace a default. See [Extensibility](extensibility.md) for the rule.

If you write a store, copy the EF behavior: the verification and its limits are only as safe as the atomicity of those calls.

## Security notes

- **Codes are encrypted, not hashed.** The default verifier stores a Data Protection payload bound to request, user, purpose, channel and destination (purpose string `RuntimeApps.Authentication.VerificationCode.v1`). It lets the server verify a code without storing it in clear, but anyone who has your **key ring** and the database can decrypt pending codes. Protect the key ring like a signing key, and use a persistent store shared by all instances. If keys are lost, pending requests stop verifying (users start again). See [Security](security.md).
- **The code is the secret.** Never log it, never return it from the API, and do not write it in your sender's logs. The development sender in the samples prints codes to the console and must never run in production.
- **Brute force.** Per-request failed-attempt locking is built in. Add [rate limiting](rate-limiting.md) in front of the endpoints for per-IP and per-handle limits.
- **Enumeration.** Anonymous flows return the same answer (and a fake handle) whether or not an account exists. Keep your sender and UI from undoing this, for example by showing different messages.
- **Cleanup.** Verification records are **not** removed automatically. There is no cleanup service for them. Expired and completed requests accumulate. If volume matters, delete old rows from `AuthenticationVerificationRequests` and `AuthenticationVerificationSends` on your own schedule. Keep sends of the last hour, because the send limit reads them.
- **Delivery failures.** The workflow does not catch an exception from your sender, so it surfaces from the start or resend call. [Forgot password](forgot-password.md) catches and logs it so the response does not reveal whether anything was sent. [Registration](registration.md) does not, so a failing sender shows up as a server error on `register` (see its security notes). Make your sender throw only for real delivery problems and never put the code in the exception message.
- **Events.** Failed verifications publish `VerificationFailed` (purpose, channel, error code) to [authentication events](authentication-events.md). It carries no code and no handle.

## Related

- [Registration](registration.md), [Forgot password](forgot-password.md), [Email change](email-change.md)
- [Entity Framework Core](entity-framework.md) for the store and the tables
- [Security](security.md), [Extensibility](extensibility.md), [Samples](samples.md)
