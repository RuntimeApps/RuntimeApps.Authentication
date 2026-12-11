# Authentication events

A stream of audit events for everything security-relevant that the library does: sign-ins and refusals, registrations, password and email changes, two-factor changes, external login links, session revocations, role and claim changes. You receive them in **sinks** that you write, and you decide where they go: a log, an audit table, a queue, a metric.

## Contents

- [Overview](#overview)
- [Requirements and dependencies](#requirements-and-dependencies)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [The events](#the-events)
- [Endpoints](#endpoints)
- [Notes for frontend developers](#notes-for-frontend-developers)
- [Configuration](#configuration)
- [Metrics](#metrics)
- [Extensibility](#extensibility)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

The events answer "what happened, to whom and when" for security reviews, alerts and support. An event says **what** and **who**, never **how**: it carries no password, token, verification code, authenticator secret, verification handle, email address or submitted user name. Only typed, bounded fields (an enum, a stable reason constant, an id, a server-known provider or method name).

The feature is **optional**. Without a sink the library publishes nothing and does no extra work.

## Requirements and dependencies

- At least one `IAuthenticationEventSink`. You write it.
- Nothing else. The events are published by the features you use: [authentication sessions](authentication-sessions.md), [registration](registration.md), [verification](verification.md), [forgot password](forgot-password.md), [email change](email-change.md), [account management](account-management.md), [external login](external-login.md), [two-factor](two-factor.md), [refresh tokens](refresh-tokens.md), [session revocation](account-status-and-session-revocation.md) and [user and role management](user-and-role-management.md).

## Quick start

```cs
public sealed class AuditLogSink(ILogger<AuditLogSink> logger) : IAuthenticationEventSink {
    public Task PublishAsync(AuthenticationEvent e, CancellationToken cancellationToken) {
        var level = e.Outcome == AuthenticationEventOutcome.Failure ? LogLevel.Warning : LogLevel.Information;
        logger.Log(level, "Authentication event {Event} {Outcome} subject={Subject} actor={Actor} correlation={Correlation} id={EventId}",
            e.Name, e.Outcome, e.SubjectUserId, e.ActorUserId, e.CorrelationId, e.EventId);
        return Task.CompletedTask;
    }
}

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    // ...
    .AddAuthenticationEvents(builder.Configuration)            // optional: options (time limit, client address)
    .AddAuthenticationEventSink<AuditLogSink>(ServiceLifetime.Singleton);
```

`AddAuthenticationEventSink<TSink>()` also registers the publisher, so it is enough on its own. Call it more than once to add more sinks. The default lifetime is `Scoped`.

The [basic sample](../Samples/RuntimeApps.Authentication.Sample/) has a `StructuredLoggingEventSink` that writes every event as one structured log entry, with the event-specific fields as JSON. Copy it as a starting point.

| Method | Behavior |
| --- | --- |
| `AddAuthenticationEventSink<TSink>(ServiceLifetime lifetime = Scoped)` | Registers a sink and the publisher. |
| `AddAuthenticationEvents(Action<AuthenticationEventOptions> configure = null)` | Sets the options and registers the publisher. Use it to publish your own events without a library sink. |
| `AddAuthenticationEvents(IConfiguration, Action<AuthenticationEventOptions> configure = null)` | Binds `Authentication:Events`, then runs `configure`. |

## How it works

1. A feature saves its change, then hands an event to `IAuthenticationEventPublisher`.
2. The publisher adds the **envelope** (event id, UTC time, correlation id, optional client address, subject and actor), then delivers the event to **every** sink **at the same time**, inside one overall time limit (`SinkTimeout`).
3. A sink that throws or does not finish in time is logged and counted, and **never changes the response** to the caller. The publisher never throws because of a sink.

**Best-effort.** The library cannot guarantee that an event was recorded. An application that must not lose a record writes it in its own transaction (for example an outbox next to the change it audits).

**After the change.** Events are published once the change is saved, and publishing takes no cancellation token on purpose: an aborted request must not drop the record of a change that already happened.

**The envelope** (set by the publisher):

| Field | Meaning |
| --- | --- |
| `Name` | Stable event name such as `login.failed`. Part of the contract and does not change between versions. |
| `Outcome` | `Success` or `Failure`. Failure means something was refused. |
| `EventId` | Unique per publish. Lets a sink drop a duplicate if it retries. |
| `OccurredAt` | UTC time. |
| `CorrelationId` | Ties the event to the request and to the other events of it: the trace id of the current activity, otherwise the HTTP trace identifier, otherwise null. |
| `ClientAddress` | The caller's IP address, **only** when `IncludeClientAddress` is on. |
| `SubjectUserId` | The account the event is about, as a string. Null when no account is involved (a login for an unknown user). |
| `ActorUserId` | The signed-in caller when it differs from the subject, which is how an administrator's action on another account is attributed. Null for a user acting on their own account and for anonymous requests. |

## The events

Every event also has the envelope fields above. The fields listed are the event-specific ones.

### Sign-in

| Name | Record | Fields | Published when |
| --- | --- | --- | --- |
| `login.succeeded` | `LoginSucceeded` | `Method`, `Provider`, `SecondFactorMethod`, `SessionId` | A session was issued. `Method` is `Password`, `ExternalProvider`, `TwoFactor` or `RegistrationVerification`. |
| `login.failed` (Failure) | `LoginFailed` | `Method`, `Reason`, `Provider`, `SecondFactorMethod`, `StatusReason` | A sign-in step was refused. The client sees one generic answer, but `Reason` is precise (below). |
| `account.locked_out` (Failure) | `AccountLockedOut` | `LockoutEnd` | Failed attempts locked the account. Once, when the lockout starts. |
| `account.status_denied` (Failure) | `AccountStatusDenied` | `Purpose`, `Status`, `StatusReason` | The [status policy](account-status-and-session-revocation.md) refused a **refresh**. Login refusals are reported as `login.failed` with `account_denied`. |

`LoginFailureReasons`: `invalid_credentials`, `unknown_user`, `email_not_confirmed`, `locked_out`, `account_denied`, `invalid_second_factor`, `invalid_challenge`, `external_login_rejected`, `verification_required`. They are for audit only and are never sent to the client. `Provider` and `SecondFactorMethod` are always the **registered** name, never text from the request.

### Accounts and credentials

| Name | Record | Fields | Published when |
| --- | --- | --- | --- |
| `user.registered` | `UserRegistered` | `Provider` | An account was created: by registration (only for created accounts, not for a reused pending or an existing one), by an external login, or by an administrator (then `ActorUserId` is set). |
| `verification.started` | `VerificationStarted` | `Purpose`, `Channel` | A verification code was started. |
| `verification.succeeded` | `VerificationSucceeded` | `Purpose`, `Channel` | A code was verified. |
| `verification.failed` (Failure) | `VerificationFailed` | `Purpose`, `Channel`, `Reason` | A verification attempt was refused. `Reason` is a verification error code. |
| `password.changed` | `PasswordChanged` | none | `POST password/change` succeeded. |
| `password.added` | `PasswordAdded` | none | `POST password` succeeded. |
| `password.reset` | `PasswordReset` | none | `POST reset-password` succeeded. |
| `email.changed` | `EmailChanged` | `Initiator` (`User` or `Administrator`) | The email address changed. The event holds neither address. |

### External login and two-factor

| Name | Record | Fields | Published when |
| --- | --- | --- | --- |
| `external_login.linked` | `ExternalLoginLinked` | `Provider`, `LinkedDuringLogin`, `UnconfirmedAccountNeutralized` | A provider was linked, by the user or by a trusted-email login. `UnconfirmedAccountNeutralized` is true when the account's password was removed first. |
| `external_login.unlinked` | `ExternalLoginUnlinked` | `Provider` | A provider was removed. |
| `two_factor.enabled` | `TwoFactorEnabled` | `Method` | Two-factor was off, and a confirmed setup turned it on. |
| `two_factor.method_enrolled` | `TwoFactorMethodEnrolled` | `Method` | Two-factor was already on, and a confirmed setup added another method. |
| `two_factor.disabled` | `TwoFactorDisabled` | `Method` | The user turned it off with this method's code. |
| `two_factor.reset` | `TwoFactorReset` | none | An administrator removed the second factor (`ActorUserId` is the administrator). |

### Sessions

| Name | Record | Fields | Published when |
| --- | --- | --- | --- |
| `refresh_token.reuse_detected` (Failure) | `RefreshTokenReuseDetected` | `SessionId`, `FamilyRevoked` | A used refresh token was presented again. |
| `sessions.revoked` | `SessionsRevoked` | `Scope`, `Reason`, `SessionId` | Sessions ended. `Scope`: `AllSessions`, `SingleSession` or `AccessTokensOnly`. `Reason` is one of `SessionRevocationReasons` (listed in [Account status and session revocation](account-status-and-session-revocation.md#who-calls-it)). |

### Roles and claims

| Name | Record | Fields | Published when |
| --- | --- | --- | --- |
| `role.assigned`, `role.removed` | `RoleAssigned`, `RoleRemoved` | `Role` | A role was added to or removed from a user. `ActorUserId` is the administrator. |
| `claim.added`, `claim.removed` | `ClaimAdded`, `ClaimRemoved` | `ClaimType` | A user claim changed. The claim **value** is never recorded. |

## Endpoints

The feature adds no endpoints.

## Notes for frontend developers

Events are a server-side concern. For clients:

- Events do not change any response, and a failing sink never affects the status code.
- The client never receives an event or a failure reason. The audit reason (`unknown_user`, `locked_out`, ...) exists so that **your** operations team can tell cases apart while the client sees one generic answer.
- If you build an "activity" or "recent sign-ins" screen from your own event store, show only the account owner's own events, and do not show other accounts' details or client addresses of other users.

## Configuration

`AuthenticationEventOptions`, section `Authentication:Events`:

| Option | Default | Effect |
| --- | --- | --- |
| `SinkTimeout` | 2 seconds | How long the library waits for the sinks of one event before it stops waiting, logs the sinks that have not finished and carries on. Sinks are asked to stop through their cancellation token. Greater than zero, at most 1 minute. |
| `IncludeClientAddress` | `false` | Adds the caller's IP address to every event. An IP address is personal data and the library stores none by itself. Turn it on when you have a retention rule for audit data, because failed-login investigations are much easier with it. |

```json
{ "Authentication": { "Events": { "SinkTimeout": "00:00:05", "IncludeClientAddress": true } } }
```

The client address is the server's `RemoteIpAddress`. Behind a proxy, configure forwarded headers for it to be the real client. See [Rate limiting](rate-limiting.md#security-notes).

## Metrics

The library publishes two counters on the meter **`RuntimeApps.Authentication`** (`System.Diagnostics.Metrics`):

| Counter | Counts |
| --- | --- |
| `runtimeapps.authentication.events.published` | Events handed to the registered sinks. |
| `runtimeapps.authentication.events.sink_failures` | Sink invocations that threw or timed out. |

With OpenTelemetry: `.AddMeter("RuntimeApps.Authentication")`. Alert on `sink_failures` rising, because it means events are being lost.

## Extensibility

| Interface or type | What it does |
| --- | --- |
| `IAuthenticationEventSink` | Receives every event: `PublishAsync(AuthenticationEvent, CancellationToken)`. You implement it. |
| `IAuthenticationEventPublisher` | `PublishAsync(AuthenticationEvent)`. The library uses it, and you can use it to publish your own events. |
| `AuthenticationEvent` | Abstract record base. Derive a sealed record with a stable lower-case name to publish your own. |

Publish an event of your own, for example an administrative suspension that the library has no operation for:

```cs
public sealed record AccountSuspended(string ReasonCode)
    : AuthenticationEvent("account.suspended");

await publisher.PublishAsync(new AccountSuspended("fraud_review") { SubjectUserId = user.Id.ToString() });
```

Rules for a sink:

- Honor the cancellation token. It is cancelled when the time limit passes.
- Do not block a thread synchronously.
- Sinks run **at the same time**. Two sinks must not share a non-thread-safe scoped object, such as one `DbContext`.
- The event is immutable and contains no secrets by design. Do not add any, for example by looking up and logging a password, token or email address.
- Do not look up the user to enrich the entry with an email address. An event holds an id by design.

Rules for your own events: keep the same standard. No secrets, and no free-form input from the request.

## Security notes

- **No secrets by design.** Events carry ids and enums. Keep it that way in sinks and in your own events.
- **Audit reasons are precise on purpose.** `login.failed` can say `unknown_user` or `locked_out`, while the client cannot tell. Protect your audit store like a security log. Anyone who can read it can enumerate accounts.
- **Personal data.** `SubjectUserId` and (when enabled) the client address are personal data. Decide the retention and who may read them.
- **Best-effort delivery.** Do not treat events as the only record for compliance. Use an outbox for that.
- **Alert on these.** `refresh_token.reuse_detected`, `two_factor.reset`, `external_login.linked` with `UnconfirmedAccountNeutralized`, `sessions.revoked` with `administrator_revoked`, `role.assigned` for privileged roles, bursts of `login.failed`, and `account.locked_out`.
- **Failures are logged.** A sink that throws is logged with its type. Do not put secrets into exception messages.
- **Order of events.** Events published for one request share a `CorrelationId`. Delivery order between sinks and across requests is not guaranteed.

## Related

- [Account status and session revocation](account-status-and-session-revocation.md), the source of `sessions.revoked` and `account.status_denied`
- [Authentication sessions](authentication-sessions.md), [Refresh tokens](refresh-tokens.md)
- [Registration](registration.md), [Verification](verification.md), [Forgot password](forgot-password.md), [Email change](email-change.md)
- [External login](external-login.md), [Two-factor authentication](two-factor.md)
- [User and role management](user-and-role-management.md)
- [Rate limiting](rate-limiting.md), [Security](security.md), [Extensibility](extensibility.md)
