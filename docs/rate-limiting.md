# Rate limiting

Brute-force and abuse control for the public authentication endpoints. It counts attempts per client address and per account, and answers `429 Too Many Requests` when a limit is passed. It is **optional and off by default**. Without it the library does not throttle by itself.

## Contents

- [Overview](#overview)
- [Requirements and dependencies](#requirements-and-dependencies)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Policies](#policies)
- [Endpoints](#endpoints)
- [Notes for frontend developers](#notes-for-frontend-developers)
- [Configuration](#configuration)
- [Extensibility](#extensibility)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Many endpoints can be attacked by repetition: password guessing at `login`, code guessing at `register/verify`, mail flooding at `forgot-password`, cost at `register` (it hashes a password and sends mail). Identity's lockout only covers wrong passwords of one account. Rate limiting covers the rest, and covers it **before** any work is done.

Choose one of three ways:

| Choice | What it is | Good for |
| --- | --- | --- |
| `AddAuthenticationRateLimiter` | The library counts attempts itself, in process memory, per client address and per account. | Single instance, or a start with no other infrastructure. |
| `UseAspNetCoreRateLimiting` | Endpoints are tagged with policy names. You define those policies with ASP.NET Core's rate limiter. | You already use ASP.NET Core's `AddRateLimiter` and want one system. It runs before the body is read, so it **cannot limit per user name**. |
| Neither | The library does not throttle. | Your gateway or WAF does it. |

You can combine the first two. Neither shares counters between instances. See [Extensibility](#extensibility) for a shared limiter.

## Requirements and dependencies

- Nothing else. The built-in limiter uses `System.Threading.RateLimiting`, which ships with .NET.
- The correct **client address** at the server. Behind a proxy or load balancer, configure forwarded headers. See [Security notes](#security-notes).
- There is no authentication event for a throttled request. Count `429` responses in your own telemetry.

## Quick start

The built-in limiter with defaults:

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    // ...
    .AddAuthenticationRateLimiter(builder.Configuration);   // binds "Authentication:RateLimiting"
```

Change a limit in configuration. List the policies you change, and give all three limits (and the window) of each one explicitly. The other policies keep their defaults:

```json
{
  "Authentication": {
    "RateLimiting": {
      "Policies": {
        "auth-login": { "ClientPermitLimit": 60, "SubjectClientPermitLimit": 5, "SubjectPermitLimit": 20, "Window": "00:01:00" },
        "auth-forgot-password": { "ClientPermitLimit": 5, "SubjectPermitLimit": 3, "Window": "00:10:00" }
      }
    }
  }
}
```

Use ASP.NET Core's limiter instead (or as well):

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .UseAspNetCoreRateLimiting();            // call before the endpoints are mapped

builder.Services.AddRateLimiter(options => {
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    // Define EVERY policy of the endpoints you map. A tagged but undefined name makes ASP.NET Core fail the request.
    foreach(var name in new[] {
        AuthenticationRateLimitPolicies.Login, AuthenticationRateLimitPolicies.ExternalLogin,
        AuthenticationRateLimitPolicies.Refresh /* "auth-refresh", used by POST refresh */ /* ... */ }) {
        options.AddPolicy(name, httpContext => RateLimitPartition.GetFixedWindowLimiter(
            httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions { PermitLimit = 20, Window = TimeSpan.FromMinutes(1) }));
    }
});

var app = builder.Build();
app.UseRateLimiter();   // before UseAuthentication/MapGroup
```

The [basic sample](../Samples/RuntimeApps.Authentication.Sample/) turns on the built-in limiter. The overload forms:

| Method | Behavior |
| --- | --- |
| `AddAuthenticationRateLimiter(Action<AuthenticationRateLimitOptions> configure = null)` | Code only. |
| `AddAuthenticationRateLimiter(IConfiguration, Action<AuthenticationRateLimitOptions> configure = null)` | Binds `Authentication:RateLimiting`, then runs `configure`. |
| `UseAspNetCoreRateLimiting()` | Tags the endpoints with the policy names. |

## How it works

Each limited endpoint, before it does any work, calls the registered `IAuthenticationRateLimiter` with:

- the **policy name** (which endpoint),
- the **client address** (`HttpContext.Connection.RemoteIpAddress`),
- a **subject**, when the endpoint has one (the submitted user name, the account id, the email, the verification handle or the challenge).

The built-in limiter keeps a **fixed window** counter for up to three dimensions, and stops at the first one that rejects:

1. **Client** (`ClientPermitLimit`): attempts from one address. IPv6 clients are grouped by `/64`, because one subscriber usually holds a whole `/64`. IPv4-mapped IPv6 is treated as IPv4.
2. **Subject and client** (`SubjectClientPermitLimit`): attempts against one subject from one address.
3. **Subject** (`SubjectPermitLimit`): attempts against one subject from everywhere. It is a ceiling for guessing that is spread over many addresses, and it is kept above the previous limit, so one attacker cannot keep the real owner locked out for long.

A limit of `0` turns that dimension off. The first rejection wins, so a blocked client cannot use up another caller's allowance. A request that passes an earlier dimension and fails a later one still counts against the earlier.

**Memory is bounded.** A subject is trimmed, upper-cased, cut to 256 characters and stored only as a 128-bit hash. Counters of idle windows are dropped, so memory follows the recent attempt rate and not the number of names ever seen.

**The 429 answer** is a problem response with a stable body (`code: "too_many_requests"`) and a `Retry-After` header in whole seconds (at least 1). It never says which limit was hit or what the caller targeted, and for `login` the answer does not depend on whether the account exists.

## Policies

Policy names are part of the configuration contract. The C# constants are in `AuthenticationRateLimitPolicies`. Other documents in this set refer to a policy by its constant name, for example `Login`.

| Constant | Key | Applied to | Subject | Default limits per minute (client / subject+client / subject) |
| --- | --- | --- | --- | --- |
| `Login` | `auth-login` | `POST login` | user name | 30 / 5 / 20 |
| `ExternalLogin` | `auth-external-login` | `POST login/external` | none | 20 / off / off |
| `Register` | `auth-register` | `POST register` | none | 5 / off / off |
| `VerifyRegistration` | `auth-register-verify` | `POST register/verify` | verification handle | 20 / off / off |
| `ResendRegistration` | `auth-register-resend` | `POST register/resend` | verification handle | 5 / off / off |
| `ForgotPassword` | `auth-forgot-password` | `POST forgot-password` | email | 5 / off / off |
| `ResetPassword` | `auth-reset-password` | `POST reset-password` | verification handle | 10 / off / off |
| `ChangePassword` | `auth-password-change` | `POST password/change` | account id | 10 / off / 10 |
| `LinkExternalLogin` | `auth-external-link` | `POST logins/link` | account id | 10 / off / 10 |
| `Refresh` | `auth-refresh` | `POST refresh` | none | 30 / off / off |
| `TwoFactorLogin` | `auth-two-factor-login` | `POST login/two-factor` | challenge | 10 / off / off |
| `TwoFactorSend` | `auth-two-factor-send` | `POST login/two-factor/send` | challenge | 10 / off / off |
| `TwoFactorManagement` | `auth-two-factor-management` | `two-factor/.../setup`, `.../confirm`, `two-factor/disable` | account id | 10 / off / 10 |
| `EmailChange` | `auth-email-change` | `POST email/change` | account id | 10 / off / 10 |
| `VerifyEmailChange` | `auth-email-change-verify` | `POST email/change/verify` | verification handle | 20 / off / off |
| `ResendEmailChange` | `auth-email-change-resend` | `POST email/change/resend` | verification handle | 5 / off / off |

The window is one minute for every default. A policy that you do not list keeps its defaults. A policy name that is **not** in the options (a name of your own) is not limited.

Not limited by the library: `logout`, the account `GET`, the administrator endpoints and the user and role management endpoints. They require authentication or a refresh token. Protect them at your gateway if you need to.

## Endpoints

The feature adds no endpoints. It adds a possible response to those listed above:

| Status | Meaning |
| --- | --- |
| `429` | A limit of the endpoint's policy was passed. Problem body with `code: "too_many_requests"` and a `Retry-After` header. |

## Notes for frontend developers

- Every endpoint above can return `429`. Handle it in one place.
- **Read `Retry-After`** (seconds). Disable the button and show a countdown. Do not retry automatically before it passes, and never in a tight loop.
- The response does not say what was limited. Show "Too many attempts, try again in a minute".
- A `429` is **not** an authentication failure. Do not clear tokens or sign the user out on it.
- Limits are per address and per account. Many users behind one corporate address or mobile carrier gateway share the address limit. If you serve such users, raise the client limits.
- With the `Login` policy, an attacker who repeatedly tries one user name can make that user's logins from **other** addresses return `429` until the window passes (the subject ceiling). Tell users that "Too many attempts" is temporary.

## Configuration

`AuthenticationRateLimitOptions`, section `Authentication:RateLimiting`. It holds `Policies`, a dictionary by policy key (case-insensitive):

| Option (per policy) | Default | Effect |
| --- | --- | --- |
| `ClientPermitLimit` | per policy (see above) | Attempts allowed from one client address per window. 0 to 100,000. 0 turns it off. |
| `SubjectClientPermitLimit` | per policy | Attempts allowed for one subject from one client address. 0 turns it off. |
| `SubjectPermitLimit` | per policy | Attempts allowed for one subject from all clients. Keep it higher than the previous one. 0 turns it off. |
| `Window` | 1 minute | Length of the window. 1 second to 1 day. |

The options are validated when the limiter is created, and the application refuses to start with an invalid value. To turn **one policy off**, set all three limits to 0.

## Extensibility

| Interface | What it does | Default |
| --- | --- | --- |
| `IAuthenticationRateLimiter` | `AcquireAsync(AuthenticationRateLimitRequest)` returns whether the attempt may proceed and an optional retry delay. | `InProcessAuthenticationRateLimiter` (fixed window, in memory) |

Register your own as a **singleton** to share counters between instances (for example one backed by Redis). The last registration wins, before or after `AddAuthenticationRateLimiter`. Requirements for an implementation:

- safe for concurrent use,
- never throws for an unknown policy name (return `Allowed`),
- bounds the memory it uses for `Subject`, which an attacker controls (hash it and cut it),
- does not log the subject in clear, because it can be a user name or an email.

```cs
builder.Services.AddSingleton<IAuthenticationRateLimiter, RedisAuthenticationRateLimiter>();
```

If no limiter is registered, the library does not throttle and the endpoints behave as before.

## Security notes

- **It is off until you turn it on.** A library user who adds nothing has no protection against password guessing beyond Identity lockout. Treat this as part of going to production. See [Security](security.md).
- **Client address.** The limiter reads `RemoteIpAddress`. Behind a reverse proxy or load balancer, that is the proxy unless you configure `UseForwardedHeaders` with the proxies you trust. Then **all users share one bucket**, which turns the limiter into a denial of service against your own users. Only trust forwarded headers from known proxies, or an attacker can pick a new address for every request.
- **Multi-instance.** Counters are per process. With three instances an attacker gets three times the allowance, and a restart clears everything. Use a shared limiter or a gateway limit when this matters.
- **Rate limits do not replace lockout.** Identity lockout is per account and persistent. The limiter protects the endpoints and their cost. Use both.
- **Subject limits are a trade-off.** They stop spread-out guessing but let an attacker slow a known user down. The defaults keep the subject ceiling above the per-address limit for that reason.
- **Mail and SMS.** `forgot-password`, `register`, `register/resend`, `email/change/resend` and `login/two-factor/send` can send messages. Their limits protect your mail budget and your users' inboxes. Keep them low.
- **ASP.NET Core mode.** Middleware runs before the body is read, so there is no per-account limit. Do not rely on it alone for `login`.
- **Order.** The limiter runs inside the endpoint, after routing and authentication but before any account lookup. A throttled request never reveals whether an account exists.

## Related

- [Security](security.md), [API conventions](api-conventions.md)
- [Registration](registration.md), [Forgot password](forgot-password.md), [Email change](email-change.md), [Two-factor authentication](two-factor.md), [External login](external-login.md), [Refresh tokens](refresh-tokens.md)
- [Authentication sessions](authentication-sessions.md) for login
- [Extensibility](extensibility.md)
