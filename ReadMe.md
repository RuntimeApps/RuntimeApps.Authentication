# RuntimeApps.Authentication

[![NuGet](https://img.shields.io/nuget/v/RuntimeApps.Authentication.svg?label=RuntimeApps.Authentication)](https://www.nuget.org/packages/RuntimeApps.Authentication/)
[![NuGet](https://img.shields.io/nuget/v/RuntimeApps.Authentication.EF.svg?label=RuntimeApps.Authentication.EF)](https://www.nuget.org/packages/RuntimeApps.Authentication.EF/)
[![Build](https://github.com/RuntimeApps/RuntimeApps.Authentication/actions/workflows/publish.yml/badge.svg)](https://github.com/RuntimeApps/RuntimeApps.Authentication/actions/workflows/publish.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

A simple, lightweight authentication and authorization library for ASP.NET Core Web APIs, built on ASP.NET Core Identity.

It gives an API that has a separate frontend (a single-page app, a mobile app) the account endpoints it needs, such as login, registration, password reset and two-factor sign-in. Every feature is opt-in: you register and map only what your application uses.

## What it is for

ASP.NET Core Identity manages users, passwords, roles and claims well. Its ready-made sign-in UI is built on MVC and Razor Pages, and its external login works by redirecting the browser. Neither fits an API that a separate client talks to.

This library keeps Identity as the foundation and adds the API layer around it:

- **Minimal API endpoints** with documented request, response and error contracts, instead of Razor Pages or MVC controllers.
- **JWT or cookie sessions**, with optional refresh tokens, issued by the same login endpoints.
- **Token-based social login** (Google, Facebook, Microsoft): the client sends the provider token and the API validates it. No redirect is involved.
- **Account flows** such as email verification, password recovery, verified email change and two-factor authentication.
- **Safe defaults** for brute-force protection, session revocation, cookie and CSRF handling, and JWT validation.
- **Testable managers.** `UserManager<TUser>` implements no interface; the library adds focused interfaces (`IUserManager<TUser>` and others) so your code can depend on abstractions and be mocked.

### When to use it

- You are building an ASP.NET Core Web API with a separate frontend or a mobile client.
- You want login, registration and account management without writing the endpoints yourself.
- You want to keep using ASP.NET Core Identity and your own `DbContext`, user and role types.

### When not to use it

- You need an OpenID Connect or OAuth 2.0 **server** (issuing tokens to third-party clients). Use a dedicated identity server for that.
- You are building a server-rendered MVC or Razor Pages application. ASP.NET Core Identity's built-in UI is a better fit.

## Packages

| Package | Purpose |
| --- | --- |
| [`RuntimeApps.Authentication`](https://www.nuget.org/packages/RuntimeApps.Authentication/) | The library: features, endpoints and the Identity wrappers. |
| [`RuntimeApps.Authentication.EF`](https://www.nuget.org/packages/RuntimeApps.Authentication.EF/) | Entity Framework Core stores for Identity and for the features that persist data (refresh tokens, verification requests, two-factor challenges). |

Both packages target `net10.0` and `net11.0`.

```
dotnet add package RuntimeApps.Authentication
dotnet add package RuntimeApps.Authentication.EF
```

You can use another Identity store provider instead of the EF package; see the [community-maintained store providers](https://github.com/dotnet/aspnetcore/tree/main/src/Identity#community-maintained-store-providers).

## Quick start

This example adds password login with JWT access tokens and a "current account" endpoint. It uses SQLite, but any EF Core provider works.

**1. Create the `DbContext`** by inheriting `IdentityDbContext`:

```cs
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

public class AppDbContext : IdentityDbContext<IdentityUser, IdentityRole, string> {
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }
}
```

**2. Add the JWT settings** to `appsettings.json`. Everything except the signing key can live here:

```json
{
  "Authentication": {
    "Jwt": {
      "RefreshInterval": "00:15:00",
      "TokenValidationParameters": {
        "ValidateIssuerSigningKey": true,
        "ValidateIssuer": true,
        "ValidIssuer": "https://api.example.com",
        "ValidateAudience": true,
        "ValidAudience": "https://api.example.com",
        "ValidateLifetime": true,
        "ClockSkew": "00:00:30"
      }
    }
  }
}
```

Keep the signing key out of source control, for example in user secrets (at least 32 characters for a symmetric key):

```
dotnet user-secrets set "Authentication:Jwt:SigningKey" "<a random string of at least 32 characters>"
```

**3. Register the services and map the endpoints** in `Program.cs`:

```cs
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.EF.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.Account;
using RuntimeApps.Authentication.Endpoints.Authentication;
using RuntimeApps.Authentication.Identity.Models;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseSqlite("Data Source=app.db"));

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
    .AddEfStores<AppDbContext, IdentityUser, IdentityRole, string>()
    .AddDefaultUserMapper<IdentityUserDto>()
    .AddValidators()
    .UseJwt(JwtBearerDefaults.AuthenticationScheme, builder.Configuration, options => {
        var key = builder.Configuration["Authentication:Jwt:SigningKey"]
            ?? throw new InvalidOperationException("Set Authentication:Jwt:SigningKey.");
        options.TokenValidationParameters.IssuerSigningKey =
            new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key));
    });

builder.Services.AddAuthorization();

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

app.MapGroup("api")
    .MapAuthenticationApi<IdentityUser, IdentityUserDto, string>();

app.MapGroup("api/account")
    .MapAccountManagementApi<IdentityUser, IdentityUserDto, string>();

app.Run();
```

For a real application, create the database with EF Core migrations and add users with the [registration](docs/registration.md) feature. To try the quick start, create the schema and one test user at startup, between `builder.Build()` and `app.Run()`:

```cs
using(var scope = app.Services.CreateScope()) {
    scope.ServiceProvider.GetRequiredService<AppDbContext>().Database.EnsureCreated();
    var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
    if(await users.FindByNameAsync("demo") == null)
        await users.CreateAsync(new IdentityUser { UserName = "demo", Email = "demo@example.com", EmailConfirmed = true }, "Demo-Passw0rd!");
}
```

**4. Log in and call the API:**

```
POST /api/login
{ "userName": "demo", "password": "Demo-Passw0rd!" }
```

A successful login returns `200` with the user and a JWT (abridged):

```json
{
  "code": 200,
  "succeeded": true,
  "data": { "id": "...", "userName": "demo", "email": "demo@example.com" },
  "meta": { "authenticationToken": "eyJ...", "expireDate": "2026-12-09T12:15:00+00:00" }
}
```

Send the token on later requests:

```
GET /api/account
Authorization: Bearer eyJ...
```

From here, add only the features you need. The [documentation index](docs/README.md) lists them in a suggested reading order.

## Features

Each feature has a document with its endpoints, configuration, notes for frontend developers and the interfaces you can replace. They are listed in the order a new project usually adds them.

### Foundations

| Feature | What it gives you |
| --- | --- |
| [Identity integration](docs/identity-integration.md) | `IUserManager`, `ISignInManager` and `IRoleManager` wrappers over ASP.NET Core Identity, custom user and role types, and the `IUserMapper` that converts users to the DTOs your API returns. |
| [Entity Framework Core](docs/entity-framework.md) | Identity stores and the entity configurations for the features that persist data. |
| [Authentication sessions](docs/authentication-sessions.md) | The login endpoints and the session issuer that decides what a successful login returns (a JWT or a cookie). |

### Credentials

| Feature | What it gives you |
| --- | --- |
| [JWT](docs/jwt.md) | JWT access tokens with startup validation of signing keys and settings, and a documented key rotation procedure. |
| [Cookie sessions](docs/cookie-sessions.md) | Secure-by-default cookie sessions, a trusted-origin check against CSRF, and CORS guidance. |
| [Refresh tokens](docs/refresh-tokens.md) | Rotating refresh tokens with reuse detection, an absolute session lifetime and cleanup. |
| [Account status and session revocation](docs/account-status-and-session-revocation.md) | A policy that decides who may sign in, and revocation of refresh tokens, cookie sessions and issued JWTs. |

### Account lifecycle

| Feature | What it gives you |
| --- | --- |
| [Verification](docs/verification.md) | The shared code-verification workflow (codes, delivery, attempt and resend limits) used by registration, password reset and email change. |
| [Registration](docs/registration.md) | Self-service registration with email verification, plus administrator provisioning. |
| [Forgot password](docs/forgot-password.md) | Password reset by verification code or by a link to your frontend. |
| [Email change](docs/email-change.md) | Verified email change for the signed-in user, and a direct change by an administrator. |
| [Account management](docs/account-management.md) | The current account, password change, adding a password, and managing linked external logins and two-factor settings. |

### Sign-in options

| Feature | What it gives you |
| --- | --- |
| [External login](docs/external-login.md) | Google, Facebook and Microsoft sign-in from a provider token, with configurable email trust and safe account linking. |
| [Two-factor authentication](docs/two-factor.md) | Authenticator-app codes as a second login step, email and SMS methods you can add, and an administrator reset. |

### Hardening and observability

| Feature | What it gives you |
| --- | --- |
| [Rate limiting](docs/rate-limiting.md) | Per-client and per-account limits on the sensitive endpoints, `429` responses with `Retry-After`, and a replaceable limiter. |
| [Authentication events](docs/authentication-events.md) | Security events (logins, failures, revocations, credential changes) delivered to sinks you register, for audit logs and metrics. |

### Administration

| Feature | What it gives you |
| --- | --- |
| [User and role management](docs/user-and-role-management.md) | Endpoints to look up users, and to manage roles, role claims, user roles and user claims. |

## Samples

Each sample is a runnable project with its own `ReadMe.md`. See the [samples guide](docs/samples.md) for how to run them.

| Sample | Shows |
| --- | --- |
| [Basic](./Samples/RuntimeApps.Authentication.Sample/) | A broad setup: JWT, registration with verification, forgot password, Google, Facebook and Microsoft login, rate limiting and authentication events. |
| [Custom model](./Samples/RuntimeApps.Authentication.Sample.CustomModel/) | Custom user and role types, and a mapper that fills them from the request and from external logins. |
| [Custom validation](./Samples/RuntimeApps.Authentication.Sample.CustomValidation/) | Configuring the Identity validators and adding your own validator. |
| [Custom store](./Samples/RuntimeApps.Authentication.Sample.CustomStore/) | Implementing your own Identity stores (an in-memory example you can adapt to another database or ORM). |
| [Role authorize](./Samples/RuntimeApps.Authentication.Sample.RoleAuthorize/) | Role management and role-based authorization. |
| [Claim authorize](./Samples/RuntimeApps.Authentication.Sample.ClaimAuthorize/) | Role and user claims, and claim-based authorization. |
| [Cookie authentication](./Samples/RuntimeApps.Authentication.Sample.CookieAuthentication/) | Cookie sessions instead of JWT, with optional refresh-token management. |
| [Custom claim](./Samples/RuntimeApps.Authentication.Sample.CustomClaim/) | Adding a custom claim to issued tokens through the claims principal factory. |
| [Email verification](./Samples/RuntimeApps.Authentication.Sample.EmailVerification/) | Registration, forgot password, verified email change and email second-factor codes sent through MailKit. |
| [Two-factor](./Samples/RuntimeApps.Authentication.Sample.TwoFactor/) | Authenticator-app and email codes as a second login step, with the administrator reset. |

## Documentation

- [Documentation index](docs/README.md): the feature documents in reading order.
- [Endpoint mapping](docs/endpoint-mapping.md): every `Map...Api` method, and how to expose only some endpoints.
- [API conventions](docs/api-conventions.md): the shared error format, status codes and rate-limit responses.
- [Security](docs/security.md): the secure defaults and what stays your responsibility.
- [Extensibility](docs/extensibility.md): every interface you can implement or replace.
- [Upgrading](docs/upgrading.md): migration steps between versions.
- [Changelog](CHANGELOG.md): what changed in each release.

## Contributing and security

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, follow [SECURITY.md](SECURITY.md) and do not open a public issue.

## License

Distributed under the MIT License. See [LICENSE](./LICENSE).
