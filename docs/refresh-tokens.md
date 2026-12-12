# Refresh tokens

Long sessions with short-lived access tokens. A refresh token is a single-use credential that the client exchanges for a new session. The library rotates it on every use, detects when an old one is replayed, and lets you end sessions one at a time or all at once.

## Contents

- [Overview](#overview)
- [Requirements and dependencies](#requirements-and-dependencies)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Endpoints](#endpoints)
- [Notes for frontend developers](#notes-for-frontend-developers)
- [Configuration](#configuration)
- [Cleaning up](#cleaning-up)
- [Account status](#account-status)
- [Extensibility](#extensibility)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Without refresh tokens, a JWT session ends when the access token expires. A long access token lifetime is risky because a signed token cannot be recalled, and a cookie session is a single ticket. Refresh tokens fix both:

- The access token (or the session cookie) stays **short-lived**.
- A **refresh token** lives much longer, is stored on the server as a hash, and can be revoked.
- Each refresh issues a **new** refresh token and spends the old one (rotation).
- Presenting a spent token is treated as theft, and the whole session is ended.

The feature is optional. Without `AddRefreshToken`, no refresh token is issued and the refresh and logout endpoints cannot be mapped.

## Requirements and dependencies

- A session mechanism: [JWT](jwt.md) or [cookie sessions](cookie-sessions.md). Both create refresh sessions when this feature is registered.
- A **store**. The [Entity Framework Core](entity-framework.md) package provides one (`AddEfRefreshTokenStore`), which needs a relational database. Or implement `IRefreshTokenStore<TKey>` yourself. The library does not register a store, and the application fails at startup if none is registered.
- The [account status policy](account-status-and-session-revocation.md), which is always present.
- Optional: [authentication events](authentication-events.md) report reuse and revocation.

## Quick start

JWT with EF Core:

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
    .AddEfStores<AppDbContext, IdentityUser, IdentityRole, string>()
    .AddEfRefreshTokenStore<AppDbContext, IdentityUser, IdentityRole, string>()
    .AddRefreshToken(builder.Configuration)          // binds the "Authentication:RefreshTokens" section
    .AddDefaultUserMapper<IdentityUserDto>()
    .UseJwt(JwtBearerDefaults.AuthenticationScheme, builder.Configuration, options => { /* signing key */ });
```

Add the entity to your `DbContext`, then create a migration:

```cs
protected override void OnModelCreating(ModelBuilder modelBuilder) {
    base.OnModelCreating(modelBuilder);
    modelBuilder.AddRefreshTokenEntity<string>();
}
```

Map the session endpoints:

```cs
app.MapGroup("api/session").MapSessionApi<IdentityUser, string>();
```

Login now also returns a `refreshToken`. The order of the registration calls does not matter.

`AddRefreshToken` has two forms:

| Overload | Behavior |
| --- | --- |
| `AddRefreshToken(IConfiguration, Action<RefreshTokenOptions> configure = null)` | Binds `Authentication:RefreshTokens`, then runs `configure`. |
| `AddRefreshToken(Action<RefreshTokenOptions> configure = null)` | Code only. All defaults apply when omitted. |

With cookie sessions the setup is the same, with `AddCookieSession` instead of `UseJwt`. See the [cookie sample](../Samples/RuntimeApps.Authentication.Sample.CookieAuthentication/).

## How it works

**Session and family.** A login creates a refresh *session*. Every refresh token that descends from that login belongs to the same family, and the family id is the `sessionId` the client sees.

**The token.** 32 random bytes, URL-safe Base64. The server stores only its SHA-256 hash, so a database leak does not reveal usable tokens. The token itself is returned once.

**Rotation.** `POST /refresh` with a valid token:

1. looks the token up by its hash,
2. checks it is not revoked and not past its expiry,
3. asks the [account status policy](account-status-and-session-revocation.md) about the user,
4. atomically marks it as used and stores a replacement, then
5. returns a new access token (or cookie) and the replacement token.

**Two lifetimes.** `TokenLifetime` is how long one refresh token is valid (default 30 days). `AbsoluteSessionLifetime` is how long the *whole session* may last since login (default 90 days). A replacement inherits the session's absolute end and can never outlive it, so rotating forever does not extend a session.

**Reuse detection.** If a token that was already replaced is presented again, either an attacker or a client with stale state is using it. When `RevokeFamilyOnReuse` is on (the default), the whole family is revoked, so the real user and the thief are both signed out. Two parallel refresh calls with the same token count as reuse. A token that was revoked by logout (and not replaced) is only rejected, without revoking more.

**Account status first.** The policy is consulted **before** the token is consumed:

- A *temporary* refusal (such as lockout) returns `401` and leaves the token usable once the lockout ends.
- A *permanent* refusal (the user is gone, or the policy says so) ends every session of that user.

In every case the client sees the same empty `401`.

**Ending sessions**

| Action | What happens |
| --- | --- |
| `POST /logout` | Revokes the family of the token sent. Already-issued access tokens stay valid until they expire. |
| `POST /logout/all` | Revokes every family of the user and rotates the security stamp, so access tokens and cookies already issued stop working too. |
| Password change or reset, email change, two-factor reset, administrative revocation | The library calls the same revocation service. See [Account status and session revocation](account-status-and-session-revocation.md). |

## Endpoints

Mapped by `MapSessionApi<TUser, TKey>()`, which needs this feature and a session issuer. The full contract is in [Authentication sessions](authentication-sessions.md#session).

| Method and path | Who | Purpose |
| --- | --- | --- |
| `POST /refresh` | Anonymous (the refresh token is the credential) | Rotate the token and issue a new session. |
| `POST /logout` | Anonymous | End the current session. |
| `POST /logout/all` | Signed-in user | End every session of the user. |

How the token travels depends on the session kind:

| | JWT | Cookie |
| --- | --- | --- |
| Where the client gets the refresh token | `refreshToken` in the login and refresh response | An HttpOnly cookie named `__Host-runtimeapps-refresh` |
| What the client sends to refresh or log out | `{ "refreshToken": "..." }` as JSON | Nothing; the browser sends the cookie |
| Refresh response | `200` with the new token | `204`; new cookies are set |

## Notes for frontend developers

- **A refresh token works once.** Save the new `refreshToken` from every refresh response before you do anything else. Keep using the old one and the session is revoked.
- **Never refresh in parallel.** Funnel all refreshes through one in-flight promise. If three requests get `401` together, they must share one refresh call.
- Refresh **before** `expireDate` of the access token, or on the first `401`, but not on every request.
- An empty `401` from `POST /refresh` means the session is over, for any reason (expired, used, revoked, blocked). Do not retry. Send the user to sign in.
- `refreshTokenExpireDate` tells you the latest the refresh token is valid. The session may end earlier at its absolute limit.
- `sessionId` identifies the session in logs and support tickets. It is not a secret.
- Store a refresh token as carefully as a password. In a browser, prefer [cookie sessions](cookie-sessions.md), where JavaScript never sees it. On mobile, use the platform's secure storage.
- For a cookie session in a **cross-site** setup, the refresh cookie is `SameSite=Strict` by default and is not sent. See [Configuration](#configuration).

## Configuration

`RefreshTokenOptions`, section `Authentication:RefreshTokens`:

| Option | Default | Effect |
| --- | --- | --- |
| `TokenLifetime` | 30 days | Lifetime of one refresh token. Must be greater than zero. |
| `AbsoluteSessionLifetime` | 90 days | Maximum lifetime of a whole session since login. Must be at least `TokenLifetime`. |
| `RevokeFamilyOnReuse` | `true` | End the whole session when a used token is presented again. Leave it on. |
| `CleanupRetention` | 30 days | How long used, revoked and expired records are kept before cleanup may delete them. Must be at least `TokenLifetime`, so a spent token is still recognized as reused for as long as it could have been valid. |
| `CleanupBatchSize` | 1000 | Records deleted per cleanup call. 1 to 10,000. |
| `CookieName` | `__Host-runtimeapps-refresh` | Name of the refresh cookie (cookie sessions only). |
| `CookiePath` | `/` | Path of the refresh cookie. The `__Host-` prefix requires `/`. |
| `CookieSameSite` | `Strict` | `SameSite` of the refresh cookie. |
| `CookieSecure` | `true` | `Secure` attribute of the refresh cookie. |

Example:

```json
{
  "Authentication": {
    "RefreshTokens": {
      "TokenLifetime": "14.00:00:00",
      "AbsoluteSessionLifetime": "60.00:00:00"
    }
  }
}
```

The application **refuses to start** if a lifetime rule above is broken. In cookie mode it also checks the refresh cookie with the same rules as the session cookie: the name is valid, a `__Host-` name has `Secure` and path `/`, `SameSite` is set, `None` needs `Secure`. The cookie is always `HttpOnly` and has no `Domain`.

For a cross-site cookie client, set `CookieSameSite = SameSiteMode.None` (with `CookieSecure = true`) so the browser sends the cookie to the API. Weigh that against third-party cookie blocking before you do.

## Cleaning up

Records are not deleted when they stop being useful: a spent token must stay so that its reuse is detected. Cleanup removes records that were revoked or replaced, or expired, **more than `CleanupRetention` ago**. It never deletes a token that is still valid.

The library never runs cleanup by itself. You schedule it. `IRefreshTokenCleanupService<TKey>.CleanupAsync` deletes at most one batch and returns the count, so repeat until it returns less than the batch size:

```cs
public sealed class RefreshTokenCleanupWorker(IServiceScopeFactory scopeFactory) : BackgroundService {
    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(6));
        do {
            await using var scope = scopeFactory.CreateAsyncScope();
            var cleanup = scope.ServiceProvider.GetRequiredService<IRefreshTokenCleanupService<string>>();
            var batch = scope.ServiceProvider.GetRequiredService<IOptions<RefreshTokenOptions>>().Value.CleanupBatchSize;
            int deleted;
            do { deleted = await cleanup.CleanupAsync(stoppingToken); } while(deleted >= batch);
        } while(await timer.WaitForNextTickAsync(stoppingToken));
    }
}

builder.Services.AddHostedService<RefreshTokenCleanupWorker>();
```

The [cookie sample](../Samples/RuntimeApps.Authentication.Sample.CookieAuthentication/RefreshTokenCleanupWorker.cs) has a fuller version with logging and error handling. Running cleanup on several instances at once is safe. `CleanupAsync` throws `InvalidOperationException` if the store does not implement `IRefreshTokenCleanupStore<TKey>` (the EF store does).

## Account status

Refresh asks the [account status policy](account-status-and-session-revocation.md) with the purpose `Refresh` before it consumes a token, and publishes `AccountStatusDenied` (and, for a permanent refusal, `SessionsRevoked` with reason `account_denied`) when it refuses. A blocked account cannot obtain a new session through refresh.

## Extensibility

| Interface | What it does |
| --- | --- |
| `IRefreshTokenService<TKey>` | Creates, rotates and revokes sessions: `CreateSessionAsync`, `RotateAsync` (returns `null` for unknown, expired, revoked or reused tokens), `RevokeAsync`, `RevokeSessionAsync` (a logout; also publishes the event and returns the session id) and `RevokeAllAsync`. Replace it to change the token format or rotation rules. |
| `IRefreshTokenStore<TKey>` | Persistence. `CreateAsync`, `FindByHashAsync`, `TryRotateAsync`, `RevokeFamilyAsync`, `RevokeAllAsync`. |
| `IRefreshTokenCleanupStore<TKey>` | Optional capability of a store: `DeleteInactiveAsync(now, retention, batchSize)`. |
| `IRefreshTokenCleanupService<TKey>` | Runs one cleanup batch with the configured retention and batch size. |

**Rules for a custom store**

- `TryRotateAsync(tokenId, expectedTokenHash, replacement, now)` must be **atomic**: consume the old token and persist the replacement as one operation, and return `false` when the old token was already consumed, revoked or expired. This is what makes concurrent replay safe.
- Assign the `Id` of a token in `CreateAsync` and `TryRotateAsync`.
- Persist `AbsoluteExpiresAt`. A record without it is treated as already expired.
- `DeleteInactiveAsync` must never delete a record that is neither revoked nor expired, and must reject a negative retention.
- Store the hash, never the token.

## Security notes

- **Rotation plus reuse detection** limits a stolen refresh token to one use before the thief's copy exposes the theft. Keep `RevokeFamilyOnReuse` on.
- **Hashed at rest.** Only SHA-256 hashes are stored. The tokens are 256-bit random values, so a fast hash is adequate.
- **Absolute lifetime** stops a session from living forever through rotation. Choose it to match how often your users should sign in again.
- **Access tokens outlive logout.** `POST /logout` ends only the refresh session. Keep access tokens short, or use `logout/all`, which also rotates the security stamp.
- **Rate limiting.** `POST /refresh` is limited per client address by the [rate limiter](rate-limiting.md) when it is registered.
- **Never log tokens.** The library does not. Do not add logging of request bodies or cookies on these endpoints.
- **Cookie mode** requires a trusted `Origin` for refresh and logout. See [CSRF protection](cookie-sessions.md#csrf-protection).

## Related

- Samples: [cookie authentication](../Samples/RuntimeApps.Authentication.Sample.CookieAuthentication/) (refresh tokens, cleanup worker).
- Previous: [JWT](jwt.md) and [Cookie sessions](cookie-sessions.md). Next: [Account status and session revocation](account-status-and-session-revocation.md).
- [Entity Framework Core](entity-framework.md) · [Authentication events](authentication-events.md) · [Security](security.md)
