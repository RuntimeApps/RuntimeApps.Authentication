# Entity Framework Core

The `RuntimeApps.Authentication.EF` package stores users, roles and the library's own records with Entity Framework Core. This document explains what it provides, how to set up your `DbContext`, and what each store needs.

## Contents

- [Overview](#overview)
- [Requirements and dependencies](#requirements-and-dependencies)
- [Quick start](#quick-start)
- [What goes into your DbContext](#what-goes-into-your-dbcontext)
- [Registration methods](#registration-methods)
- [Endpoints](#endpoints)
- [Notes for frontend developers](#notes-for-frontend-developers)
- [Configuration](#configuration)
- [Extensibility](#extensibility)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

The core package has no database code. It talks to interfaces such as `IRefreshTokenStore<TKey>`. The EF package implements them on top of your own `DbContext`:

| Store | Registered by | Entity added with | Used by |
| --- | --- | --- | --- |
| ASP.NET Core Identity user and role stores | `AddEfStores` | Identity's own entities (from `IdentityDbContext`) | Everything |
| Refresh-token store | `AddEfRefreshTokenStore` | `AddRefreshTokenEntity<TKey>()` | [Refresh tokens](refresh-tokens.md) |
| Verification-request store | `AddVerificationRequestStore` | `AddVerificationRequestEntity<TKey>()` | [Verification](verification.md) |
| Two-factor challenge store | `AddTwoFactorChallengeStore` | `AddTwoFactorChallengeEntity<TKey>()` | [Two-factor authentication](two-factor.md) |

The library owns no `DbContext` and no migrations. You add the entities to your context and create migrations in your own project, so the tables live in your database next to your data.

You do not have to use the EF package. Any store can be replaced with your own implementation of the same interface. See [Extensibility](extensibility.md).

## Requirements and dependencies

- The `RuntimeApps.Authentication.EF` NuGet package, which targets `net10.0` and `net11.0` and references `Microsoft.AspNetCore.Identity.EntityFrameworkCore`. Install the EF Core provider for your database (SQL Server, PostgreSQL, SQLite and so on) in your own project.
- The [Identity integration](identity-integration.md) builder.
- **A relational provider for refresh tokens.** The refresh-token store rotates a token with a transaction and a set-based update, and throws `NotSupportedException` on a non-relational provider such as the EF in-memory provider.

## Quick start

A context for the Identity stores only:

```cs
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

public class AppDbContext : IdentityDbContext<IdentityUser, IdentityRole, string> {
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }
}
```

Registration:

```cs
using RuntimeApps.Authentication.EF.DependencyInjection;

builder.Services.AddDbContext<AppDbContext>(options => options.UseSqlServer(connectionString));

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
    .AddEfStores<AppDbContext, IdentityUser, IdentityRole, string>();
```

Then create and apply migrations as for any EF Core project (`dotnet ef migrations add Initial`, `dotnet ef database update`).

## What goes into your DbContext

`AddEfStores` needs the default Identity entities for your user, role and key types: the user, the role, and `IdentityUserClaim<TKey>`, `IdentityUserRole<TKey>`, `IdentityUserLogin<TKey>`, `IdentityUserToken<TKey>` and `IdentityRoleClaim<TKey>`. Deriving from `IdentityDbContext<TUser, TRole, TKey>` gives you all of them. The application checks this at startup and refuses to start with a message that lists what is missing. Custom claim, login, token or user-role entity types are not supported by the built-in stores.

For each optional store, add its entity in `OnModelCreating`. Call `base.OnModelCreating` first:

```cs
protected override void OnModelCreating(ModelBuilder modelBuilder) {
    base.OnModelCreating(modelBuilder);
    modelBuilder.AddRefreshTokenEntity<string>();         // refresh tokens
    modelBuilder.AddVerificationRequestEntity<string>();  // registration, forgot password, email change
    modelBuilder.AddTwoFactorChallengeEntity<string>();   // two-factor login
}
```

The type argument is your key type. All three methods are in the `RuntimeApps.Authentication.EF.Features.*.Configurations` namespaces.

| Method | Tables it adds |
| --- | --- |
| `AddRefreshTokenEntity<TKey>()` | `AuthenticationRefreshTokens` |
| `AddVerificationRequestEntity<TKey>()` | `AuthenticationVerificationRequests`, `AuthenticationVerificationSends` |
| `AddTwoFactorChallengeEntity<TKey>()` | `AuthenticationTwoFactorChallenges`, `AuthenticationTwoFactorUsedCodes` |

Add only the entities of the features you use. If you add an entity, create a migration so the table exists. If you call a store's registration method without adding its entity, the first request that uses the store fails.

**Upgrading.** Adding a feature to an existing application means a new migration that creates its tables. Existing Identity tables are not touched. See [Upgrading](upgrading.md) when coming from an earlier version.

## Registration methods

All are in the `RuntimeApps.Authentication.EF.DependencyInjection` namespace.

| Method | Called on | What it registers |
| --- | --- | --- |
| `AddEfStores<TDbContext, TUser, TRole, TKey>()` | the library builder | `UserStore` and `RoleStore` for Identity, plus the startup check of the model. |
| `AddEfRefreshTokenStore<TDbContext, TUser, TRole, TKey>()` | the library builder | `IRefreshTokenStore<TKey>`, which also supports `IRefreshTokenCleanupStore<TKey>`. |
| `AddVerificationRequestStore<TDbContext, TKey>()` | `builder.Services` | `IVerificationRequestStore<TKey>`. |
| `AddTwoFactorChallengeStore<TDbContext, TKey>()` | `builder.Services` | `ITwoFactorChallengeStore<TKey>`, which also supports cleanup. |

The last two extend `IServiceCollection`, so call them on `builder.Services`:

```cs
builder.Services.AddVerificationRequestStore<AppDbContext, string>();
builder.Services.AddTwoFactorChallengeStore<AppDbContext, string>();
```

Every store registration uses `TryAdd`, so a store you registered earlier is kept.

A store uses the **same scoped `DbContext`** as the Identity stores. That is deliberate: it lets one `SaveChanges` call cover related changes. It also means you should not hold a store across requests.

## Endpoints

This package adds no endpoints.

## Notes for frontend developers

Nothing here is visible to a client. The choice of store does not change any request or response.

## Configuration

The EF package has no options of its own. Configure the database provider, connection string, retry policy and so on on your `DbContext` as usual. Retry-on-failure (`EnableRetryOnFailure`) is supported: the refresh-token store runs its transaction inside EF's execution strategy.

Notes on the tables:

- **Keys.** The primary key of each library table uses your key type. The refresh-token `UserId` column for `string` keys is limited to 450 characters, like Identity's own.
- **Dates.** Refresh-token timestamps are stored as binary ticks, so range predicates work the same on every relational provider, including SQLite.
- **Token hashes.** The refresh-token table stores only the SHA-256 hash of each token, never the token. See [Refresh tokens](refresh-tokens.md).
- **Indexes.** The refresh-token table has a unique index on the token hash and indexes that serve lookup by user and family, expiry, and cleanup.

### Cleanup

Library records are kept for a while after they stop being useful, so reuse can be detected. Deleting them is your job: the library never runs cleanup on its own. Refresh tokens and two-factor challenges each have a cleanup service that deletes one bounded batch (`IRefreshTokenCleanupService<TKey>` and `ITwoFactorCleanupService<TKey>`). The [refresh tokens](refresh-tokens.md#cleaning-up) document shows a hosted worker that calls the first. The verification feature has no cleanup service in this version, so plan to delete old rows from `AuthenticationVerificationRequests` and `AuthenticationVerificationSends` yourself.

## Extensibility

| Interface | Implemented by the EF package as | You might replace it to |
| --- | --- | --- |
| `IUserStore<TUser>` and the other Identity stores | `UserStore<TUser, TRole, TDbContext, TKey>` | Use another database or ORM. Register your store with `AddStores`. |
| `IRoleStore<TRole>`, `IRoleClaimStore<TRole>` | `RoleStore<TRole, TDbContext, TKey>` | The same. |
| `IRefreshTokenStore<TKey>`, `IRefreshTokenCleanupStore<TKey>` | `EfRefreshTokenStore<TDbContext, TKey>` | Keep refresh tokens in Redis or another store. `TryRotateAsync` must be atomic. |
| `IVerificationRequestStore<TKey>` | `EfVerificationRequestStore<TDbContext, TKey>` | Keep verification requests elsewhere. State changes must be atomic. |
| `ITwoFactorChallengeStore<TKey>` | `EfTwoFactorChallengeStore<TDbContext, TKey>` | Keep challenges elsewhere. State changes must be atomic. |

To extend an EF store (for example to add a column), derive from the Identity `UserStore` class, override what you need, and register it with `AddStores`. The custom store sample shows the structure. The contracts and their rules are described in each feature's document.

## Security notes

- **Keep the context scoped.** Stores rely on the per-request `DbContext`. Do not register the context as a singleton.
- **Protect the tables.** They hold password hashes (Identity), refresh-token hashes and verification records. Restrict database access, and encrypt backups.
- **Migrations are yours.** Review each generated migration before applying it. Adding an entity must not alter your Identity tables.
- **Atomicity matters.** Refresh-token rotation, code attempts and challenge changes depend on atomic updates for replay protection. A custom store must keep that guarantee, or tokens and codes become reusable.

## Related

- Samples: the [basic sample](../Samples/RuntimeApps.Authentication.Sample/) adds the verification entity, the [cookie sample](../Samples/RuntimeApps.Authentication.Sample.CookieAuthentication/) adds the refresh-token entity and a cleanup worker.
- [Identity integration](identity-integration.md) · [Refresh tokens](refresh-tokens.md) · [Verification](verification.md) · [Two-factor authentication](two-factor.md)
- [Extensibility](extensibility.md) · [Security](security.md)
