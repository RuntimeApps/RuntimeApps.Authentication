# Cookie sessions

Browser sessions held in an HttpOnly cookie. After login the server sets a session cookie, and the browser sends it back automatically. The client never handles a token.

## Contents

- [Overview](#overview)
- [Requirements and dependencies](#requirements-and-dependencies)
- [Quick start](#quick-start)
- [Using your own cookie registration](#using-your-own-cookie-registration)
- [CSRF protection](#csrf-protection)
- [Session validation](#session-validation)
- [Endpoints](#endpoints)
- [Notes for frontend developers](#notes-for-frontend-developers)
- [Configuration](#configuration)
- [Account status](#account-status)
- [Extensibility](#extensibility)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

`AddCookieSession` does three things in one call:

1. Registers ASP.NET Core's cookie authentication scheme with hardened settings: `Secure`, `HttpOnly`, `Path=/`, no `Domain`, a `__Host-` name prefix, and `401`/`403` answers instead of redirects to a login page.
2. Registers the cookie [session issuer](authentication-sessions.md), so login sets the cookie.
3. Turns on protection that a cookie needs and a bearer token does not: a [trusted origin check](#csrf-protection) against forged cross-site requests, and [session validation](#session-validation) against the security stamp and the account status policy.

Choose cookies when your client is a browser application served from your own site. For mobile apps or other servers, use [JWT](jwt.md).

## Requirements and dependencies

- [Identity integration](identity-integration.md) and a store ([Entity Framework Core](entity-framework.md) or your own).
- HTTPS. The cookie is `Secure` and the application refuses a configuration that would send it over HTTP.
- Optional: [refresh tokens](refresh-tokens.md), which add a second, longer-lived cookie and the `refresh` and `logout` endpoints.
- A cookie application cannot also register the JWT issuer for the same user type. See [Authentication sessions](authentication-sessions.md).

## Quick start

```cs
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
    .AddEfStores<AppDbContext, IdentityUser, IdentityRole, string>()
    .AddDefaultUserMapper<IdentityUserDto>()
    .AddValidators()
    .AddCookieSession(options => {
        options.TrustedOrigins.Add("https://app.example.com");   // only if the client runs on another origin
    });

builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapGroup("api").MapAuthenticationApi<IdentityUser, IdentityUserDto, string>();
app.MapGroup("api/account").MapAccountManagementApi<IdentityUser, IdentityUserDto, string>();
```

`POST /api/login` now sets the session cookie, and `[Authorize]` endpoints accept it. The [cookie sample](../Samples/RuntimeApps.Authentication.Sample.CookieAuthentication/) adds refresh tokens, trusted origins from configuration and a cleanup worker.

`AddCookieSession(Action<CookieSessionOptions> configure = null, Action<CookieAuthenticationOptions> configureCookie = null)`:

- `configure` sets the [common session settings](#configuration), including `TrustedOrigins`.
- `configureCookie` reaches rarer cookie settings (events, ticket store). It runs after the library's defaults, and the startup check still judges the result.

Call it once. A second call throws `InvalidOperationException`, and registering the same scheme name with `AddCookie` as well makes the application fail when it builds its authentication options.

## Using your own cookie registration

If you already register the cookie scheme with `AddCookie`, keep it and add only the issuer:

```cs
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(CookieAuthenticationDefaults.AuthenticationScheme, options => {
        options.Cookie.Name = "__Host-myapp";
        options.Cookie.Path = "/";
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.HttpOnly = true;
    })
    .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
    // ...
    .AddCookieAuthenticationSessionIssuer(options => options.Scheme = CookieAuthenticationDefaults.AuthenticationScheme);
```

`CookieSessionOptions.Scheme` must match the scheme you registered. In this mode the cookie name, `SameSite`, expiry and sliding settings come from your `AddCookie` call, and the same-named properties of `CookieSessionOptions` are ignored. The library still checks your cookie at startup and refuses to start if it is unsafe:

- `Cookie.SecurePolicy` must be `Always`. `SameAsRequest` and `None` can issue the cookie without `Secure`, for example when TLS ends at a proxy.
- `Cookie.Domain` must not be set. A domain makes the browser send the cookie to every subdomain.
- `Cookie.HttpOnly` must be `true`.
- `SameSite` must be `Strict`, `Lax` or `None` (not unspecified), and `None` needs `Secure`.
- A `__Host-` name needs `Secure`, `Path=/` and no domain. A `__Secure-` name needs `Secure`.
- The name must be a valid cookie name.

If the scheme is not a registered cookie scheme at all, startup fails with a message that says so.

## CSRF protection

A browser attaches cookies to **any** request to your API, including one started by another site. The library protects its own endpoints, and gives you a filter for yours.

**What is checked.** For every request that is not `GET`, `HEAD`, `OPTIONS` or `TRACE`, the request must carry exactly one `Origin` header that is either

- the origin of the request itself (scheme, host and port the server sees), or
- an entry in `CookieSessionOptions.TrustedOrigins`.

Otherwise the server answers `403` with `code: "forbidden_origin"` and does no work. This covers login, refresh and logout, the account, email-change, administration, user and role endpoints. It does **not** automatically cover anonymous registration, registration verification and password-recovery endpoints. Add the exact paths of anonymous state-changing endpoints to `CookieSessionOptions.TrustedUnauthorizedApis`, then have your host origin middleware check those paths even when the session cookie is absent. For example, registration verification should be included because it establishes a cookie session.

**What it means in practice**

- A browser sets `Origin` itself on cross-origin requests and on `POST`, `PUT`, `PATCH` and `DELETE`. A web page cannot forge or remove it.
- A request **without** an `Origin` header is rejected. Command-line tools and server-to-server clients that call a cookie-mode API must send an `Origin` header that is trusted.
- Each `TrustedOrigins` entry is an exact origin: scheme, host and optional port, with no path. `https://App.example.com:443` and `https://app.example.com` are the same. A wildcard is not supported, and an invalid entry fails startup.
- **CORS is not a substitute.** Allowing an origin in a CORS policy does not trust it here, and a trusted origin is not allowed in CORS. A cross-origin browser client needs both: `TrustedOrigins` so its writes are accepted, and a CORS policy with `AllowCredentials()` so it may send cookies and read responses.
- Behind a reverse proxy, configure forwarded headers (`UseForwardedHeaders`) so the server sees the public scheme and host. Otherwise the app's "own origin" is wrong and same-origin requests are rejected.

**Your own endpoints.** Add the same check to endpoints that rely on the cookie:

```cs
app.MapGroup("api/orders")
   .RequireAuthorization()
   .RequireTrustedOrigin();   // namespace RuntimeApps.Authentication.Endpoints.Security
```

It works on a single endpoint or a group.

`SameSite=Lax` (the default) is a second layer: browsers do not send the cookie on cross-site `POST` requests. It is not a replacement, because it does not cover everything, for example requests between sibling subdomains.

## Session validation

By default (`ValidateSession = true`) Identity's security stamp validator checks the cookie while it is in use. A session is rejected, and its cookie removed, when:

- the security stamp changed: password change or reset, email change, two-factor reset, `logout/all` or administrative revocation, or
- the [account status policy](account-status-and-session-revocation.md) no longer allows the account (purpose `SessionValidation`).

**The check does not run on every request.** By default it runs at most every **30 minutes** per session, which is ASP.NET Core Identity's own default. Until then a revoked cookie keeps working. Shorten the window with `ValidationInterval`:

```cs
.AddCookieSession(options => options.ValidationInterval = TimeSpan.FromMinutes(1))
```

A shorter interval costs one user lookup per interval per session. `TimeSpan.Zero` checks on every request. Note that this sets Identity's `SecurityStampValidatorOptions.ValidationInterval`, which applies to every cookie scheme in the application that uses Identity's security stamp validator.

`ValidateSession = false` switches the check off entirely: a cookie then stays valid until it expires, whatever happens to the account.

## Endpoints

This feature adds no routes. Login (`POST /login`) sets the cookies. With [refresh tokens](refresh-tokens.md), `POST /refresh`, `POST /logout` and `POST /logout/all` are available. See [Authentication sessions](authentication-sessions.md#endpoints).

In cookie mode:

- The login response carries the user in `data` and **no token**.
- `POST /refresh` sends no body and answers `204`.
- `POST /logout` clears the session cookie and the refresh cookie.

## Notes for frontend developers

- Use `credentials: "include"` on every `fetch` (or `withCredentials` in XHR), so the browser sends and stores the cookies.
- You cannot read the cookies from JavaScript (`HttpOnly`). To know whether the user is signed in, call an authenticated endpoint such as `GET /api/account` and treat `401` as signed out.
- Same site, different origin (for example `app.example.com` and `api.example.com`) works with the default `SameSite=Lax`, because both are the same site. The server must list your origin in `TrustedOrigins` and allow it in CORS with credentials.
- A **cross-site** client (for example `app.example.org` calling `api.example.com`) needs `SameSite=None` on the cookies. Browsers increasingly block third-party cookies, so prefer hosting the API under the same site as the app, or use [JWT](jwt.md).
- A `403` with `code: "forbidden_origin"` means the request's `Origin` is not trusted. Check the server's `TrustedOrigins`, not your code.
- `401` means the session is gone. With refresh tokens, call `POST /refresh` once and retry. Otherwise send the user to sign in.
- There is no CSRF token to fetch or send.

## Configuration

`CookieSessionOptions`, set in the `AddCookieSession` or `AddCookieAuthenticationSessionIssuer` callback:

| Option | Default | Effect |
| --- | --- | --- |
| `Scheme` | `Cookies` | Name of the cookie authentication scheme. Must be set. With `AddCookieSession` it names the scheme the library registers. |
| `CookieName` | `__Host-runtimeapps-session` | Cookie name. The `__Host-` prefix makes browsers accept the cookie only when it is `Secure`, `Path=/` and has no `Domain`. `AddCookieSession` only. |
| `SameSite` | `Lax` | `Strict`, `Lax` or `None`. Use `None` only for cross-site clients. `AddCookieSession` only. |
| `ExpireTimeSpan` | 8 hours | How long the cookie ticket is valid. Must be greater than zero. `AddCookieSession` only. |
| `SlidingExpiration` | `true` | Renews the ticket on activity. `AddCookieSession` only. |
| `IsPersistent` | `false` | `false`: a session cookie that goes away when the browser closes. `true`: a persistent cookie that survives it. |
| `ValidateSession` | `true` | Check the cookie against the security stamp and account status. See [Session validation](#session-validation). |
| `ValidationInterval` | `null` (Identity's 30 minutes) | How often the check runs. Must not be negative. |
| `TrustedOrigins` | empty | Extra origins allowed to send state-changing requests. Empty trusts only the application's own origin. |
| `TrustedUnauthorizedApis` | empty | Exact paths of anonymous state-changing APIs that the host application's origin middleware must protect even without a session cookie. Paths start with `/` and contain no query or fragment. |

The "AddCookieSession only" options are ignored when you register the cookie yourself with `AddCookie`; set the equivalent on the cookie options.

## Account status

The cookie is checked against the [account status policy](account-status-and-session-revocation.md) at each validation (see above), so a suspended account loses its session after at most `ValidationInterval`. Login and refresh check the policy immediately.

## Extensibility

| Interface or hook | What it does |
| --- | --- |
| `IAuthenticationSessionIssuer<TUser>` | The cookie implementation signs the user in with the configured scheme. With refresh tokens it also creates the refresh session and sets the refresh cookie. It replaces an existing refresh cookie, ending the previous session. |
| `configureCookie` (argument of `AddCookieSession`) | Customize `CookieAuthenticationOptions`: events, a distributed ticket store, the login path. The startup check still applies. |
| `RequireTrustedOrigin()` | Endpoint filter for your own cookie-authenticated endpoints. |
| `IUserClaimsPrincipalFactory<TUser>` | Choose the claims stored in the cookie. |

Any `OnValidatePrincipal` handler you add to the cookie options runs after the library's validation and only sees sessions that survived it.

## Security notes

- **Keep the defaults** (`__Host-` prefix, `Secure`, `HttpOnly`, `Lax`) unless you have a concrete reason. The startup check blocks the worst changes, but `SameSite=None` and a long `ExpireTimeSpan` widen your exposure.
- **Shorten `ValidationInterval`** if immediate revocation matters. Thirty minutes is a long time after a password change.
- **A shared data protection key ring** is needed when you run several instances. The cookie ticket is encrypted with ASP.NET Core Data Protection. Without a persistent, shared key ring, users are signed out on restart or at the next instance. See [Security](security.md).
- **Always HTTPS,** and set HSTS in production.
- **Do not put secrets in claims.** They are encrypted in the cookie but are part of the principal on the server.
- **Do not skip the origin check** for your own cookie-authenticated endpoints that change state.

## Related

- Sample: [cookie authentication](../Samples/RuntimeApps.Authentication.Sample.CookieAuthentication/).
- Previous: [Authentication sessions](authentication-sessions.md). Alternative: [JWT](jwt.md). Next: [Refresh tokens](refresh-tokens.md).
- [Account status and session revocation](account-status-and-session-revocation.md) · [Security](security.md) · [API conventions](api-conventions.md)
