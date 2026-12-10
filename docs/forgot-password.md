# Forgot password

Password recovery for users who cannot sign in. The user asks for a reset, receives a code (or a link) by email, and sets a new password. Every other session of the account ends when the password changes.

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

Two steps, both anonymous:

1. `POST forgot-password` with an email address. The response is always the same.
2. `POST reset-password` with the handle, the code (or link token) and the new password.

Two delivery methods:

| Method | What the user gets | What the client does |
| --- | --- | --- |
| `VerificationCode` (default) | A short code in the email. | Shows a code screen. Keeps the `verificationHandle` from step 1 and sends it with the code. |
| `Link` | An email with a link to **your frontend** (`FrontendResetUrl`). | The frontend page reads the handle and token from the URL fragment and sends them back. |

Only an account with a **confirmed email** can recover. An unconfirmed account gets the same response and no message.

A signed-in user who knows the current password uses [account management](account-management.md#change-password) instead.

## Requirements and dependencies

- [Verification](verification.md): `AddVerificationServices`, a request store and a sender.
- `AddForgotPassword` on the builder.
- Optional: [rate limiting](rate-limiting.md) (policies `ForgotPassword`, `ResetPassword`), [authentication events](authentication-events.md) (`PasswordReset`), [session revocation](account-status-and-session-revocation.md) (ends the account's other sessions).

The mapping method throws at startup and names the missing service if something above is not registered.

## Quick start

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddVerificationServices(builder.Configuration)
    .AddForgotPassword(builder.Configuration, options => {
        options.Method = ForgotPasswordMethod.VerificationCode;   // or Link
    })
    .AddEfStores<AppDbContext, IdentityUser<int>, IdentityRole<int>, int>()
    // ... session, mapper
    ;

builder.Services.AddVerificationRequestStore<AppDbContext, int>();
builder.Services.AddScoped<IVerificationSender<IdentityUser<int>, int>, MyVerificationSender>();

app.MapGroup("api").MapPasswordRecoveryApi<IdentityUser<int>, int>();
```

Request and reset with a code:

```http
POST /api/forgot-password
{ "email": "ada@example.com" }

200 OK
{ "message": "If an eligible account exists for this email address, recovery instructions will be sent.",
  "verificationHandle": "Zk3..." }
```

```http
POST /api/reset-password
{ "verificationHandle": "Zk3...", "credential": "482913", "newPassword": "N3w!Passw0rd" }

200 OK
```

For the link method, set the frontend page and let your sender build the URL:

```json
{
  "Authentication": {
    "ForgotPassword": {
      "Method": "Link",
      "FrontendResetUrl": "https://app.example.com/reset-password"
    }
  }
}
```

```cs
// In your IVerificationSender, for a password-reset message in link mode:
var link = context.CreateVerificationUrl(code);
// https://app.example.com/reset-password#handle=...&token=...
```

`AddForgotPassword` has three forms:

| Overload | Behavior |
| --- | --- |
| `AddForgotPassword(IConfiguration)` | Binds `Authentication:ForgotPassword`. |
| `AddForgotPassword(IConfiguration, Action<ForgotPasswordOptions>)` | Binds the section, then runs the delegate. |
| `AddForgotPassword(Action<ForgotPasswordOptions> configure = null)` | Code only. |

See also the [email verification sample](../Samples/RuntimeApps.Authentication.Sample.EmailVerification/), which has both methods and a MailKit sender.

## How it works

**Request** (`IForgotPasswordService.RequestAsync`)

1. Normalizes the email. A malformed value gets the same answer as any other.
2. Looks up the account. It must exist and have a confirmed email.
3. Starts a `PasswordReset` verification to the account's address and sends the message through your sender.
4. Returns the generic response. In code mode the response holds a `verificationHandle`. If no message was sent (no such account, unconfirmed account, send limit reached), the handle is a random value that never verifies. In link mode no handle is returned, because the link carries it.

A failure to deliver (your sender throws) is logged and never shown, so the response cannot reveal that an account exists.

**Reset** (`IForgotPasswordService.ResetAsync`)

1. Rejects oversized input: handle over 128 characters, credential over 4096, password over 1024.
2. **Checks** the handle and credential without consuming them. In link mode it also verifies the Identity reset token.
3. Runs the password validators against the new password. A weak password is rejected here, **before** the code is consumed, so the user can try again with the same code.
4. **Consumes** the code (atomic, once), then calls Identity `ResetPasswordAsync`.
5. Publishes `PasswordReset` and revokes every session of the account (`SessionRevocationReasons.PasswordReset`). Refresh tokens are revoked and access tokens and cookies issued earlier stop working.

Every failure of steps 1 to 4 returns the same answer, `400` `InvalidPasswordReset`, except password policy errors, which are listed.

Resetting the password does **not** sign the user in. The client sends them to the sign-in screen.

## Endpoints

Mapped by `MapPasswordRecoveryApi<TUser, TKey>()`. Both endpoints are anonymous.

### `POST forgot-password`

Body: `{ "email": "ada@example.com" }`

| Status | Meaning |
| --- | --- |
| `200` | Always, including for a missing, malformed or unknown email. Body is `ForgotPasswordResponse`: `message` and, in code mode, `verificationHandle`. This is a plain object, not wrapped in `Result`. |
| `429` | Rate limit policy `ForgotPassword`. The limit can be per client address and per email. |

### `POST reset-password`

Body: `{ "verificationHandle": "...", "credential": "...", "newPassword": "..." }`

`credential` is the code, or the token from the link.

| Status | Meaning |
| --- | --- |
| `200` | The password was changed. All other sessions ended. |
| `400` | `InvalidPasswordReset` (handle or code wrong, expired, used, locked, or the account is not eligible), or the new password fails the password rules. The password errors list the rules. |
| `429` | Policy `ResetPassword` (subject: the handle). |

These endpoints do not perform the cross-site origin check (they are anonymous and carry no cookies). See [API conventions](api-conventions.md).

## Notes for frontend developers

- **Always show the same message** after the first call, whatever the response says: "If this address has an account, we sent instructions." Never say "no account found".
- **Code mode:** go to a screen that asks for the code and the new password, holding the `verificationHandle` from step 1. You can ask for the new password on the same screen, because a weak password does not use up the code.
- **Link mode:** build the page at `FrontendResetUrl`. Read `handle` and `token` from `location.hash` (the part after `#`), send them as `verificationHandle` and `credential`, then **clear the fragment** (`history.replaceState`) so they do not stay in the address bar or history. Fragments are not sent to servers, so they do not reach access logs or `Referer` headers.
- Show the password rules from the `400` response. Do not guess them in the client.
- `400 InvalidPasswordReset` means: wrong or expired code, used already, too many wrong codes, or an ineligible account. Offer "send me a new code" (start again from step 1).
- On `200`, send the user to sign in. Existing sessions on other devices are ended, so tell them they will need to sign in again.
- Throttle the "send again" button. Respect `429`.

## Configuration

`ForgotPasswordOptions`, section `Authentication:ForgotPassword`:

| Option | Default | Effect |
| --- | --- | --- |
| `Method` | `VerificationCode` | `VerificationCode` sends a code, and `Link` sends a link to `FrontendResetUrl`. |
| `FrontendResetUrl` | none | The page in your frontend that handles the link. Required for `Link`. Must be an **absolute HTTPS** URL without embedded credentials (`user:pass@`). Validated at startup. |

Code length, lifetime, attempt limits and send limits come from [`VerificationOptions`](verification.md#configuration).

## Account status

Resetting a password does not sign the user in, so the [account status policy](account-status-and-session-revocation.md) is not consulted. The next sign-in goes through it as usual. Only accounts with a confirmed email can start a reset.

## Extensibility

| Interface | What it does |
| --- | --- |
| `IForgotPasswordService<TUser, TKey>` | `RequestAsync` and `ResetAsync`. Replace it to change the flow. |
| `IForgotPasswordVerificationWorkflow<TUser, TKey>` | The verification workflow plus `CheckAsync` (validate a credential without consuming it). |
| `IVerificationSender<TUser, TKey>` | Delivers the message. Use `context.TokenGeneratorType` to tell a code from a link, and `context.CreateVerificationUrl(token)` to build the link. |
| `IVerificationPurposeHandler<TUser, TKey>` | Replace the `PasswordReset` handler to change eligibility. |
| `ISessionRevocationService<TUser>` | Decides what ending sessions means. |

See [Extensibility](extensibility.md).

## Security notes

- **No enumeration.** The request answer is identical for unknown, unconfirmed, confirmed and rate-limited cases. Do not add differences in your sender, your UI, or your logs that a caller can see.
- **Reset needs a confirmed email.** An address that was never confirmed cannot be used to take over an account.
- **Codes are one-use and limited.** A code is consumed atomically, wrong guesses lock the request (default 5), and codes expire (default 10 minutes). The credential is **checked before it is consumed**, so a weak password does not burn the code and a stranger's wrong guess cannot be used to cancel the real request except by locking it with repeated wrong guesses. Add [rate limiting](rate-limiting.md) per email and per handle.
- **Sessions end.** A successful reset revokes every session, including a thief's. If revocation is not registered, issued tokens stay valid until they expire, so keep [session revocation](account-status-and-session-revocation.md) enabled.
- **Links.** Use HTTPS only, and put the handle and token in the fragment (the library does). The `FrontendResetUrl` is read from configuration and never from the request, so an attacker cannot make the library email a link to their own site.
- **Delivery.** Anyone with access to the mailbox can reset the password. Email security is part of your account security. Consider [two-factor](two-factor.md) for sign-in, and note that reset itself does not ask for a second factor.
- **Never log** codes, tokens or handles. See [Verification](verification.md#security-notes).

## Related

- [Verification](verification.md), the engine
- [Account management](account-management.md#change-password) for a known password
- [Account status and session revocation](account-status-and-session-revocation.md)
- [Rate limiting](rate-limiting.md), [Authentication events](authentication-events.md)
- [API conventions](api-conventions.md), [Security](security.md)
