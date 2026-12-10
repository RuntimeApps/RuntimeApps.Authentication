# Email change

A signed-in user changes their own email address. The new address must prove it belongs to them with a code before anything changes. An administrator endpoint can set an address directly.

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

The email address is the account's recovery channel, so changing it is a sensitive operation. The flow:

1. The user, signed in, proves they are still the owner (current password, or a fresh token from a linked provider) and names the new address.
2. A code goes to the **new** address.
3. The user enters the code. Only then is the address changed, and **every session of the account ends**, so the user (and anyone who held a stolen session) must sign in again.
4. Optionally, the **old** address is told about the change.

## Requirements and dependencies

- [Verification](verification.md): `AddVerificationServices`, a request store and a sender.
- `AddEmailChange` on the builder. It registers the re-authentication check and the token provider that Identity needs for `ChangeEmailAsync`.
- A signed-in user: [JWT](jwt.md) or [cookie sessions](cookie-sessions.md).
- Optional: [session revocation](account-status-and-session-revocation.md) (ends the sessions), [rate limiting](rate-limiting.md), [authentication events](authentication-events.md) (`EmailChanged`), an `IEmailChangeNotifier` for the old address.
- For re-authentication with a provider token: [external login](external-login.md) providers.

The mapping methods throw at startup and name the missing service.

## Quick start

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddVerificationServices(builder.Configuration)
    .AddEmailChange(options => options.RequireReauthentication = true)
    .AddEfStores<AppDbContext, IdentityUser<int>, IdentityRole<int>, int>()
    // ... session, mapper
    ;

builder.Services.AddVerificationRequestStore<AppDbContext, int>();
builder.Services.AddScoped<IVerificationSender<IdentityUser<int>, int>, MyVerificationSender>();

// The signed-in user:  POST email/change, email/change/verify, email/change/resend
app.MapGroup("api/account").MapUpdateEmailApi<IdentityUser<int>, int>();

// Optional, administrator:  PUT admin/users/{userId}/email
app.MapGroup("api").MapUpdateUserEmailApi<IdentityUser<int>>("EmailAdmin");
```

Change an address:

```http
POST /api/account/email/change
Authorization: Bearer <token>

{ "newEmail": "ada.new@example.com", "currentPassword": "S3cure!pass" }

202 Accepted
{ "data": { "message": "...", "verificationHandle": "Zk3...", "expiresAt": "2026-12-10T12:10:00Z" } }
```

```http
POST /api/account/email/change/verify
Authorization: Bearer <token>

{ "verificationHandle": "Zk3...", "code": "482913" }

200 OK
```

Optionally tell the old address:

```cs
public sealed class MyEmailChangeNotifier(IEmailService email) : IEmailChangeNotifier<IdentityUser<int>> {
    public Task NotifyEmailChangedAsync(
        IdentityUser<int> user, string previousEmail, string newEmail,
        EmailChangeInitiator initiator, CancellationToken cancellationToken = default) =>
        email.SendAsync(previousEmail, "Your email address was changed", "...", cancellationToken);
}

builder.Services.AddScoped<IEmailChangeNotifier<IdentityUser<int>>, MyEmailChangeNotifier>();
```

The [email verification sample](../Samples/RuntimeApps.Authentication.Sample.EmailVerification/) maps all of this and includes a MailKit notifier. Take care with `MapUpdateUserEmailApi("Admin")` in that sample: its comment explains why a real application should use a dedicated policy.

## How it works

**Start** (`IEmailChangeService.StartAsync`)

1. Trims and validates the new address: a plain address up to 256 characters, not a display name or a list.
2. Refuses a locked-out account (`423`).
3. Checks **re-authentication** (unless disabled). This comes before the service looks at the new address, so only the account's owner learns anything about it. See [Account management](account-management.md#re-authentication).
4. Refuses the address the account already has (`400 EmailUnchanged`).
5. If **another account** holds the new address, answers exactly like success: a handle that never completes, and no email is sent.
6. Otherwise starts an `EmailChange` verification to the new address and returns the handle. A newer request **supersedes** older pending changes of the same account.
7. If the hourly send limit for that address is reached, it also answers like success (the limit is per destination, so reporting it would show that someone asked for that address).

**Verify** (`IEmailChangeService.VerifyAsync`)

1. Rejects oversized input (handle over 128, code over 64).
2. **Checks** the code without consuming it, and requires that the request was **started by this same account**. A code that reaches another user's session is useless and does not burn the real request.
3. Consumes the code and changes the address through Identity `ChangeEmailAsync`. The user name follows the email when it equalled the old address. If the address was taken in the meantime, the change fails as "unavailable".
4. Publishes `EmailChanged`, **revokes every session** (`SessionRevocationReasons.EmailChanged`), then calls the notifier. The event holds neither address.

Any failure of verify is the same `400 InvalidEmailChange`.

**Resend** creates a new code for the same request. The old code stops working.

**Administrator** (`SetEmailAsAdministratorAsync`) changes the address directly, with no code, and marks it confirmed. It reports a taken address as `409` (the administrator is authorized to know), supersedes the account's pending changes, ends all its sessions and calls the notifier.

## Endpoints

User endpoints (`MapUpdateEmailApi<TUser, TKey>()`). All require a signed-in user. In cookie mode they also check the request origin ([Cookie sessions](cookie-sessions.md)).

### `POST email/change`

Body (`StartEmailChangeModel`):

| Field | Meaning |
| --- | --- |
| `newEmail` | Required, up to 256 characters. |
| `currentPassword` | Re-authentication by password. |
| `reauthenticationProvider`, `reauthenticationToken` | Re-authentication by a fresh token from a linked [external provider](external-login.md). Used when no password is sent. |

| Status | Meaning |
| --- | --- |
| `202` | Accepted. `Result<EmailChangeVerificationResponse>` with `message`, `verificationHandle`, `expiresAt`. The same for a free address and an address that another account holds. |
| `400` | Invalid email (`InvalidEmail`), same as the current one (`EmailUnchanged`), or a verification error. |
| `401` | Not signed in. |
| `403` | Re-authentication failed (`ReauthenticationRequired`). |
| `423` | The account is locked out. |
| `429` | Rate limit policy `EmailChange` (subject: the user id). |

### `POST email/change/verify`

Body: `{ "verificationHandle": "...", "code": "..." }`

| Status | Meaning |
| --- | --- |
| `200` | The address changed. All sessions of the account ended. |
| `400` | `InvalidEmailChange`: wrong code, expired, used, locked, started by another account, or the address is no longer available. |
| `401` | Not signed in. |
| `429` | Policy `VerifyEmailChange` (subject: the handle). |

### `POST email/change/resend`

Body: `{ "verificationHandle": "..." }`

| Status | Meaning |
| --- | --- |
| `202` | A new code was sent. |
| `400` | Not resendable (unknown, used, expired, cooldown). |
| `401` | Not signed in. |
| `429` | Policy `ResendEmailChange` (subject: the handle). |

### `PUT admin/users/{userId}/email` (administrator)

Mapped by `MapUpdateUserEmailApi<TUser>(string authorizationPolicy = null)`. Requires the role `Administrator`, or the named policy. Body: `{ "newEmail": "..." }`.

| Status | Meaning |
| --- | --- |
| `204` | The address is set and confirmed, pending changes are superseded and the user's sessions ended. Also returned, with no other effect, when the address already is the user's confirmed one. |
| `400` | Invalid email. |
| `401`, `403` | Not signed in, or not allowed. |
| `404` | Unknown user. |
| `409` | Another account holds the address (`EmailInUse`). |

## Notes for frontend developers

- Collect `newEmail` **and** the current password on the same form. Users who signed up with a provider and have no password use the provider's re-authentication (see [Account management](account-management.md#re-authentication)). Get the list of linked providers from `GET logins`.
- A `202` does not tell you that the address is free. Show: "We sent a code to the new address if it can be used."
- A `403` on start means the password was wrong. Careful: wrong passwords count toward **lockout**. Do not retry in a loop.
- On `200` from verify, the session you hold **is over**. Clear stored tokens and the cached user, tell the user their address changed and they must sign in again, then go to the sign-in screen. A `401` on the next call is expected.
- Keep the handle between start and verify (memory or `sessionStorage`). Starting again replaces the pending request, and the old code stops working.
- Verification must be done in a session of the same account that started it. If the user signs out and in again, the old handle still works for the same account.
- Update any displayed email from the next login or from `GET /` ([account management](account-management.md)).
- Remember the confirmation goes to the new mailbox. Tell the user to look there.

## Configuration

`EmailChangeOptions` (passed to `AddEmailChange(Action<EmailChangeOptions>)`):

| Option | Default | Effect |
| --- | --- | --- |
| `RequireReauthentication` | `true` | The start step needs `currentPassword` or provider re-authentication. If you set it to `false`, the signed-in session alone decides, and a stolen session can start an email change. Keep it `true` unless another control covers that. |

Code length, lifetime, attempts and send limits come from [`VerificationOptions`](verification.md#configuration). `AddEmailChange` has no configuration-section overload.

## Account status

Changing the email address does not issue a session, so the [account status policy](account-status-and-session-revocation.md) is not consulted. A locked-out account cannot start a change (`423`). The user must sign in again afterwards, and that sign-in goes through the policy.

## Extensibility

| Interface | What it does |
| --- | --- |
| `IEmailChangeService<TUser>` | `StartAsync`, `VerifyAsync`, `ResendAsync`, `SetEmailAsAdministratorAsync`. |
| `IEmailChangeNotifier<TUser>` | Optional. Told about a completed change with the previous and new address and who started it (`EmailChangeInitiator.User` or `Administrator`). Best-effort: an exception is logged and does not fail the change. **No default is registered**, so nothing is sent unless you add one. |
| `IVerificationSender<TUser, TKey>` | Delivers the code to the new address. |
| `IVerificationPurposeHandler<TUser, TKey>` | Replace the EmailChange handler to change how the address is applied. |
| `Reauthenticator<TUser>` | The re-authentication check (virtual `IsReauthenticatedAsync`). Shared with [two-factor](two-factor.md) setup. |

See [Extensibility](extensibility.md).

## Security notes

- **Takeover protection.** The change needs fresh proof of ownership **and** a code from the new mailbox. A stolen session alone is not enough while `RequireReauthentication` is on.
- **Sessions end.** After the change every session is revoked, including the attacker's if the account was compromised. Keep [session revocation](account-status-and-session-revocation.md) enabled.
- **Notify the old address.** Register an `IEmailChangeNotifier`. It is the owner's only warning when someone else changes the address. The notification must not contain a way to undo the change without authentication.
- **No enumeration.** The user endpoint answers alike for a free address, a taken address and a rate-limited one. Only the administrator endpoint reports `409`.
- **Verify is bound to the account.** The request records who started it, and a code presented by another account is rejected without being consumed.
- **Race safety.** The new address is checked again when the change is applied, so two accounts cannot both end up with it.
- **Administrator power.** Anyone who can call `PUT admin/users/{userId}/email` can move any account to an address they control and then reset the password. Protect it with a dedicated, narrow policy. The call ends the user's sessions and is the kind of action to log and alert on.
- **Wrong passwords count.** Re-authentication failures count toward Identity lockout, so a stolen session cannot be used to guess the password without limit. Add rate limiting for `email/change`.
- A minor inconsistency in the code: the XML documentation on `StartEmailChangeModel` says re-authentication is always required, while `RequireReauthentication` can switch it off. The option is what the service uses.

## Related

- [Verification](verification.md), the engine
- [Account management](account-management.md), including [re-authentication](account-management.md#re-authentication)
- [Account status and session revocation](account-status-and-session-revocation.md)
- [Authentication events](authentication-events.md), [Rate limiting](rate-limiting.md)
- [User and role management](user-and-role-management.md) for other administrator endpoints
- [Cookie sessions](cookie-sessions.md), [API conventions](api-conventions.md)
