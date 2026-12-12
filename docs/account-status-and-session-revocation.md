# Account status and session revocation

Two halves of one question: *may this account hold a session right now?* The **account status policy** answers it whenever a session starts or is checked. **Session revocation** ends sessions when something security-relevant changes. Both are always present. You customize them rather than switch them on.

## Contents

- [Overview](#overview)
- [Requirements and dependencies](#requirements-and-dependencies)
- [Quick start](#quick-start)
- [Account status policy](#account-status-policy)
- [Session revocation](#session-revocation)
- [Endpoints](#endpoints)
- [Notes for frontend developers](#notes-for-frontend-developers)
- [Configuration](#configuration)
- [Extensibility](#extensibility)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

| | Account status policy | Session revocation |
| --- | --- | --- |
| Question | Is this account allowed to sign in or keep a session? | End the sessions of this account now. |
| When | At login, second login step, refresh, every authenticated request (session validation) and registration completion. | After a password, email, role, claim, external-login or two-factor change, on logout of all sessions, on refresh-token reuse, and on an administrator's request. |
| Default | Identity lockout, confirmed email and `CanSignIn`. | Revoke refresh tokens, then rotate the security stamp. |
| Interface | `IAccountStatusPolicy<TUser>` | `ISessionRevocationService<TUser>` |

Without these, "disable a user" would mean editing every endpoint. With them, one rule applies to password login, external login, two-factor, refresh, cookie sessions and bearer tokens alike.

## Requirements and dependencies

- Nothing to register. `AddRuntimeAppsAuthentication` registers the default policy. The default revocation service is registered with the session features.
- Revocation of **refresh sessions** needs [refresh tokens](refresh-tokens.md). Without them only the security stamp rotates.
- Revoking **issued access tokens** needs session validation: built into [cookie sessions](cookie-sessions.md), and for [JWT](jwt.md) it is on by default with `UseJwt` (`AddJwtSessionValidation`).
- Optional: [authentication events](authentication-events.md) (`AccountStatusDenied`, `SessionsRevoked`).

## Quick start

Add your own rule, for example an administrative disable flag on a custom user:

```cs
public sealed class AppUser : IdentityUser<int> {
    public bool IsDisabled { get; set; }
}

// Wrap the default policy, so lockout, email confirmation and CanSignIn still apply.
public sealed class AppAccountStatusPolicy(DefaultAccountStatusPolicy<AppUser, int> inner) : IAccountStatusPolicy<AppUser> {
    public async Task<AccountStatusResult> EvaluateAsync(
        AppUser user, AccountStatusPurpose purpose, CancellationToken cancellationToken = default) {
        if(user is { IsDisabled: true })
            return AccountStatusResult.Permanent("disabled");
        return await inner.EvaluateAsync(user, purpose, cancellationToken);
    }
}

// Register before the library's own registration so yours wins.
builder.Services.AddScoped<DefaultAccountStatusPolicy<AppUser, int>>();
builder.Services.AddScoped<IAccountStatusPolicy<AppUser>, AppAccountStatusPolicy>();
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<AppUser, IdentityRole<int>, int>()
    // ...
    ;
```

Then end the user's sessions when you disable them (an application operation, not an endpoint of the library):

```cs
public async Task DisableAsync(AppUser user, ISessionRevocationService<AppUser> revocation) {
    user.IsDisabled = true;
    await userManager.UpdateAsync(user);
    // Refresh tokens are revoked and the security stamp changes, so access tokens and cookies stop working too.
    await revocation.RevokeAllSessionsAsync(user, SessionRevocationReasons.AdministratorRevoked, CancellationToken.None);
}
```

Even without the revocation call, a disabled user is refused at the next request, because the session validation asks the policy. Revoking just makes it immediate and also kills refresh tokens.

`DefaultAccountStatusPolicy<TUser, TKey>` is a public class and its `EvaluateAsync` is virtual, so inheriting from it is an alternative to wrapping it.

## Account status policy

`IAccountStatusPolicy<TUser>.EvaluateAsync(user, purpose, cancellationToken)` returns an `AccountStatusResult`:

| Outcome | Meaning |
| --- | --- |
| `Allowed` | The account may sign in or keep its session. |
| `Temporary` | Denied for now, and it ends by itself. An Identity lockout. |
| `Permanent` | Denied, and it is not expected to end by itself: disabled, pending deletion, email not confirmed. |

`Permanent` is the zero value. A policy that forgets to set an outcome **denies**, never allows. The optional `Reason` string is for logs and [events](authentication-events.md) only. It is never sent to the client.

### Where the policy runs (the purposes)

| `AccountStatusPurpose` | Asked when | What the client sees on denial |
| --- | --- | --- |
| `PasswordLogin` | The password is right and a session or second step is about to start. | The usual `401 authentication_failed`, same as a wrong password. |
| `ExternalLogin` | A provider identity was resolved to an account. | `401 external_authentication_failed`. |
| `TwoFactor` | A second-step code is checked or sent. | The generic second-factor `401`. |
| `Refresh` | A refresh token is exchanged. | An empty `401`. A permanent denial also ends every session of the user. See [Refresh tokens](refresh-tokens.md#account-status). |
| `SessionValidation` | An access token or session cookie is validated on a request. | `401`. The token or cookie stops working. |
| `RegistrationCompletion` | A pending registration was verified. The email is already confirmed. | `403` from `register/verify`. |

Your policy can apply different rules to different purposes.

### The default policy

`DefaultAccountStatusPolicy<TUser, TKey>` applies, in this order:

1. No user: `Permanent("user_not_found")`.
2. Locked out by Identity: `Temporary("locked_out")`.
3. Email not confirmed:
   - purpose `ExternalLogin`: allowed (the external-login email gate decides, see [External login](external-login.md));
   - or the account has an external login and `RequireEmailVerificationForExternalLogins` is off: allowed;
   - otherwise `Permanent("email_not_confirmed")`.
4. `CanSignInAsync` is false: `Permanent("sign_in_not_allowed")`. (Identity's own rule would refuse every unconfirmed account, which is why it is consulted only for confirmed ones.)
5. Otherwise `Allowed`.

Temporary and permanent matter in one place: [refresh](refresh-tokens.md). A temporary refusal leaves the refresh token usable after the lockout, and a permanent refusal revokes all of the user's sessions.

### Requirements of a policy

- It must be fast. It runs on **every authenticated request** when JWT session validation or cookie validation is on, and on every login.
- It must not throw for a normal denial. Return `Permanent` or `Temporary`.
- It gets your user type. No base class is required.
- It must never put the reason into an HTTP response.

## Session revocation

`ISessionRevocationService<TUser>` is the one place that ends sessions:

| Method | What it does | Use when |
| --- | --- | --- |
| `RevokeAllSessionsAsync(user, reason, ct)` | Revokes every refresh-token session of the user, **then** rotates the security stamp. | The credential or the account's security state changed. |
| `InvalidateAccessTokensAsync(user, reason, ct)` | Rotates the security stamp only. Refresh sessions survive, so a client recovers by refreshing and gets current claims. | The data inside tokens changed (roles, claims) but the user is still trusted. |

Both throw `InvalidOperationException` if the stamp cannot be rotated, so a silent failure never leaves old tokens valid. Both publish one `SessionsRevoked` [event](authentication-events.md) with the scope and the reason.

**Order and cancellation.** Refresh tokens are revoked first, because after the stamp changes a client tries to refresh. Callers pass `CancellationToken.None` after the change that triggered the revocation is saved, so a disconnecting client cannot leave half the work undone.

**What stops working.**

| Artifact | Stops working because |
| --- | --- |
| Refresh token | It is revoked (all sessions case only). |
| Cookie session | The security stamp validator rejects the cookie at the next request. |
| JWT access token | Session validation compares the `session_version` claim with the stamp. This needs `AddJwtSessionValidation`, which `UseJwt` enables. Without it the access token lives until it expires. |

### Who calls it

| Reason (`SessionRevocationReasons`) | Trigger | Scope |
| --- | --- | --- |
| `logout` | `POST logout`. The refresh token service ends the one session and publishes the event itself. | single |
| `logout_all` | `POST logout/all` | all |
| `password_changed` | `POST password/change` | all |
| `password_added` | `POST password` | all |
| `password_reset` | `POST reset-password` | all |
| `email_changed` | Email change verified, or an administrator sets the address | all |
| `two_factor_reset` | Administrator reset of two-factor | all |
| `external_login_unlinked` | `POST logins/unlink` | all |
| `account_neutralized` | An unconfirmed account had its password removed so a verified provider identity could be linked | all |
| `administrator_revoked` | `DELETE admin/users/{userId}/sessions` | all |
| `roles_changed` | A role assigned or removed through the user-role endpoints | access tokens only |
| `claims_changed` | A user claim changed through the user-claim endpoints | access tokens only |
| `refresh_token_reuse` | A used refresh token was presented again. Published by the refresh token service. | the family (one session) |
| `account_denied` | The status policy permanently denied a refresh. Published by the refresh token service. | all |

Roles and claims changed **outside** the library's endpoints (directly through `UserManager`, SQL, an import) do not invalidate tokens. Call `InvalidateAccessTokensAsync` yourself.

Changes to **roles themselves** are not tied to a user, so the library does not end any session for them: creating, updating or deleting a role, and adding or removing a **role claim** through the role and role-claim endpoints. Users who hold the role keep the old role and role-claim data in their access tokens until those tokens expire (or until the user's stamp changes for another reason). This is a documented limitation, not a bug. To close the gap:

- keep access token lifetimes short ([JWT](jwt.md));
- for a change that must apply at once (removing a sensitive permission, deleting a role), find the users who hold the role and call `InvalidateAccessTokensAsync(user, reason, ct)` for each, or `DELETE admin/users/{userId}/sessions` to end all of a user's sessions;
- treat role and role-claim endpoints as administrator-only, since a permission that is *added* to a role takes effect for existing tokens only after they are reissued.

## Endpoints

| Method and path | Who | Purpose |
| --- | --- | --- |
| `POST logout/all` | Signed-in user | End every session of the current user. Mapped with the [refresh token](refresh-tokens.md) endpoints. |
| `DELETE admin/users/{userId}/sessions` | Administrator | End every session of a user. |

`DELETE admin/users/{userId}/sessions` is mapped by `MapAdminUserApi` when `ISessionRevocationService` is registered. Pass `mapSessionRevocation: false` to leave it out. It needs the role `Administrator` or the named policy, checks the request origin in cookie mode, and returns:

| Status | Meaning |
| --- | --- |
| `204` | Sessions ended. Also when the user had none. No token is returned. |
| `401`, `403` | Not signed in, or not allowed. |
| `404` | Unknown user. |

The account status policy has no endpoints of its own.

## Notes for frontend developers

- **Any request can return `401` at any time**, even with a token that has not expired, because the account was disabled, locked, or its sessions were revoked. Handle it in one place: try one refresh, and if that fails go to sign-in.
- The client **cannot tell why**. A lockout, a disabled account and a revoked session look the same. Show a neutral "Please sign in again".
- A lockout is temporary. A refresh during a lockout returns `401` but does not spend the refresh token. Do not clear the stored refresh token on the first `401`. See [Refresh tokens](refresh-tokens.md#notes-for-frontend-developers).
- After a password change, a password reset, an email change, or an unlink, **every** session is gone, including the one you hold. See [Account management](account-management.md#notes-for-frontend-developers).
- After an administrator changes roles or claims, the user's **access token** stops working but the **refresh token** still does. The next refresh returns a token with the new roles. Refresh once and retry.

## Configuration

There are no options for the policy or the revocation service. These settings change how they behave:

| Setting | Effect |
| --- | --- |
| `JwtSessionValidationOptions` (`AddJwtSessionValidation`) | `Enabled` (default `true`), `ClaimType`, `Domain`, `CacheDuration` (default zero: every request checks the user). A positive `CacheDuration` saves a lookup per request but delays every revocation, suspension and deletion by up to that long, in each instance separately. See [JWT](jwt.md#session-validation). |
| `CookieSessionOptions.ValidationInterval` | How often a cookie session is revalidated (default: Identity's 30 minutes when unset). See [Cookie sessions](cookie-sessions.md). |
| `VerificationOptions.RequireEmailVerificationForExternalLogins` | Whether an unconfirmed account with an external login may sign in (default `false`: it may). |
| Identity `LockoutOptions` | When an account is locked. See [Identity integration](identity-integration.md). |

## Extensibility

| Interface | What it does | Default |
| --- | --- | --- |
| `IAccountStatusPolicy<TUser>` | The rules above. | `DefaultAccountStatusPolicy<TUser, TKey>` |
| `ISessionRevocationService<TUser>` | Ends sessions. Replace it to also notify other systems or to revoke custom tokens. | `SessionRevocationService<TUser, TKey>` |
| `IUserSecurityStampManager<TUser>` | Reads and rotates the security stamp. | `RuntimeAppsUserManager` |
| `IRefreshTokenService<TKey>` | Revokes refresh sessions. | See [Refresh tokens](refresh-tokens.md). |

Register yours before the library's `Add*` call. See [Extensibility](extensibility.md). If you replace the revocation service, keep its guarantees: finish both steps once started, rotate the stamp, and publish `SessionsRevoked`.

## Security notes

- **Fail closed.** An unknown outcome is a denial. An unknown user in a token fails session validation.
- **One answer for the client.** Reasons stay in logs and events. Never copy `AccountStatusResult.Reason` into a response: it can reveal that an account exists or why it is denied.
- **Disable means two steps.** Setting a flag the policy reads makes the next request fail. Revoking the sessions also kills refresh tokens at once. Do both.
- **Revocation is not undone by itself.** A cookie that was copied before revocation stops at the next validation. For JWT without session validation nothing stops it. Do not turn session validation off for an application where users can be disabled.
- **Cache duration.** A non-zero `CacheDuration` is a deliberate delay in every revocation. Choose it as the longest time a disabled user may keep using the API.
- **Multi-instance.** The stamp lives in the database, so all instances see a revocation. Only the optional per-process cache differs.
- **Revocation can fail.** If the stamp cannot be saved, the call throws. Do not swallow it in your own code. Tell the administrator that the user was not signed out.
- **Concurrency.** Two revocations at once are safe. A login that races a revocation can end up with a session issued just before the stamp changed. That session is rejected at its next validation.

## Related

- [Refresh tokens](refresh-tokens.md), [JWT](jwt.md), [Cookie sessions](cookie-sessions.md)
- [Authentication sessions](authentication-sessions.md) for login and the session issuer
- [Authentication events](authentication-events.md)
- [User and role management](user-and-role-management.md) for role and claim changes
- [Security](security.md), [Extensibility](extensibility.md)
