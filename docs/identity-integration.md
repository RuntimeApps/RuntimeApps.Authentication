# Identity integration

How the library builds on ASP.NET Core Identity: which services it registers, how the user manager and sign-in manager are shared, how users are mapped to the DTO your API returns, and how to use your own user, role and store types.

Read this first. Every other feature builds on it.

## Contents

- [Overview](#overview)
- [Requirements and dependencies](#requirements-and-dependencies)
- [Quick start](#quick-start)
- [What the library registers](#what-the-library-registers)
- [Custom user and role types](#custom-user-and-role-types)
- [The user mapper](#the-user-mapper)
- [Endpoints](#endpoints)
- [Notes for frontend developers](#notes-for-frontend-developers)
- [Configuration](#configuration)
- [Extensibility](#extensibility)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

The library does not replace ASP.NET Core Identity. It uses Identity's `UserManager`, `SignInManager`, `RoleManager`, validators, password hasher and stores, and adds three things on top:

- **Focused manager interfaces.** `IUserManager<TUser>` and ten smaller interfaces (password, email, lockout and so on) are implemented by one `RuntimeAppsUserManager<TUser>`. A service depends on the one area it needs.
- **A user mapper.** `IUserMapper<TUser, TUserDto>` converts the user entity to the DTO the endpoints return, so your entity never goes straight to the wire.
- **Account rules.** The sign-in manager asks the [account status policy](account-status-and-session-revocation.md) whether an account may keep a session, and the user manager publishes a lockout event.

`AddRuntimeAppsAuthentication<TUser, TRole, TKey>()` sets all of this up. The type arguments are your user type, your role type and the key type (`string`, `int`, `Guid`).

## Requirements and dependencies

- The `RuntimeApps.Authentication` package. `TUser` must derive from `IdentityUser<TKey>` and have a public parameterless constructor. `TRole` must derive from `IdentityRole<TKey>`.
- A user store and a role store. The [Entity Framework Core](entity-framework.md) package provides them, or you can supply your own (see [Custom stores](#custom-stores)).
- No other feature is required.

## Quick start

```cs
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
    .AddEfStores<AppDbContext, IdentityUser, IdentityRole, string>()   // from RuntimeApps.Authentication.EF
    .AddDefaultUserMapper<IdentityUserDto>()
    .AddValidators();
```

| Call | What it does | Required |
| --- | --- | --- |
| `AddRuntimeAppsAuthentication` | Registers the managers, the account service and the defaults. It extends `AuthenticationBuilder`, so call it on the result of `AddAuthentication()`. | Yes |
| `AddEfStores` or `AddStores` | Registers the user and role stores. | Yes |
| `AddDefaultUserMapper<TDto>` or `AddUserMapper` | Tells the endpoints which DTO to return. | Yes, for the endpoints |
| `AddValidators` | Registers Identity's password, user and role validators if you did not, and optionally sets `IdentityOptions`. | Recommended |

A session mechanism ([JWT](jwt.md) or [cookie](cookie-sessions.md)) is also needed before anyone can sign in. See [Authentication sessions](authentication-sessions.md).

## What the library registers

`AddRuntimeAppsAuthentication` registers these with `TryAdd`, so anything you registered earlier is kept (see [Extensibility](extensibility.md#how-to-replace-a-service)).

| Service | Implementation | Notes |
| --- | --- | --- |
| `UserManager<TUser>`, `RuntimeAppsUserManager<TUser>`, `IUserManager<TUser>` and the ten focused interfaces | `RuntimeAppsUserManager<TUser>` | One scoped instance serves all of them, so a change made through one is seen through the others. |
| `SignInManager<TUser>`, `ISignInManager<TUser>` | `RuntimeAppsSignInManager<TUser>` | Also scoped and shared. It is internal; replace it through the interface or derive your own `SignInManager<TUser>` registration. |
| `RoleManager<TRole>`, `IRoleManager<TRole>` | `RuntimeAppsRoleManager<TRole>` | |
| `IUserAccountService<TUser>` | `UserAccountService<TUser, TKey>` | Password login, external login and registration completion. |
| `IAccountStatusPolicy<TUser>` | `DefaultAccountStatusPolicy<TUser, TKey>` | See [Account status](account-status-and-session-revocation.md). |
| `ISessionRevocationService<TUser>` | `SessionRevocationService<TUser, TKey>` | |
| Identity validators, hasher, normalizer, claims principal factory, `IdentityErrorDescriber` | Identity's defaults | |
| `IUserMapper<TUser, IdentityUserDto<TKey>>` | `DefaultIdentityUserMapper` | For string keys, `IUserMapper<TUser, IdentityUserDto>` is registered too. |

The library does not call `AddIdentity` or `AddIdentityCore`. It registers the services itself, and you set Identity's options through [`AddValidators`](#configuration) or `services.Configure<IdentityOptions>(...)`.

### The managers

| Interface | Area |
| --- | --- |
| `IUserManager<TUser>` | Create, update, delete and find users. |
| `IUserPasswordManager<TUser>` | Passwords: check, change, add, reset. |
| `IUserEmailManager<TUser>` | Email address, confirmation and change tokens. |
| `IUserPhoneNumberManager<TUser>` | Phone number and its tokens. |
| `IUserLoginManager<TUser>` | External logins linked to the user. |
| `IUserClaimManager<TUser>` | User claims. |
| `IUserRoleManager<TUser>` | User roles. |
| `IUserTwoFactorManager<TUser>` | Two-factor flag, authenticator key, recovery codes. |
| `IUserLockoutManager<TUser>` | Lockout state and failed-attempt counting. |
| `IUserTokenManager<TUser>` | Identity token providers and stored tokens. |
| `IUserSecurityStampManager<TUser>` | The security stamp. |
| `ISignInManager<TUser>` | Password and external sign-in checks. Separate from user management on purpose. |
| `IRoleManager<TRole>` | Roles and role claims. |

Most of Identity's manager methods have no `CancellationToken`. The library checks cancellation before it starts one, and lets a call that has started finish, so a saved change is never reported as cancelled.

## Custom user and role types

Derive from the Identity base types and pass them as type arguments. The [custom model sample](../Samples/RuntimeApps.Authentication.Sample.CustomModel/) uses an `int` key:

```cs
public class AppUser : IdentityUser<int> {
    public string Name { get; set; }
}
public class AppRole : IdentityRole<int> { }

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<AppUser, AppRole, int>()
    .AddEfStores<AppDbContext, AppUser, AppRole, int>()
    .AddUserMapper<AppUserDto, AppUserMapper>();
```

Use the same three type arguments everywhere: in the builder, in `MapAuthenticationApi<AppUser, AppUserDto, int>()` and in the other `Map...Api` calls.

### A custom user manager

To change Identity's behavior (for example to override `AccessFailedAsync` or password checks), derive from `RuntimeAppsUserManager<TUser>` and register it with `AddUserManager<TManager>()`. It becomes the single instance behind `UserManager<TUser>`, `IUserManager<TUser>` and every focused interface:

```cs
public class AppUserManager : RuntimeAppsUserManager<AppUser> {
    public AppUserManager(IUserStore<AppUser> store, IOptions<IdentityOptions> options,
        IPasswordHasher<AppUser> hasher, IEnumerable<IUserValidator<AppUser>> userValidators,
        IEnumerable<IPasswordValidator<AppUser>> passwordValidators, ILookupNormalizer normalizer,
        IdentityErrorDescriber errors, IServiceProvider services, ILogger<UserManager<AppUser>> logger)
        : base(store, options, hasher, userValidators, passwordValidators, normalizer, errors, services, logger) { }
}

builder.Services.AddAuthentication(...)
    .AddRuntimeAppsAuthentication<AppUser, AppRole, int>()
    .AddUserManager<AppUserManager>();
```

If you register your own `UserManager<TUser>` instead, it must derive from `RuntimeAppsUserManager<TUser>`. Otherwise the application throws when the manager is first resolved, with a message that points to `AddUserManager`.

### Custom stores

`AddEfStores` is the usual choice. To store users elsewhere, call `AddStores<TUserStore, TRoleStore>()` with:

- a user store that derives from `UserStoreBase<TUser, TRole, TKey, IdentityUserClaim<TKey>, IdentityUserRole<TKey>, IdentityUserLogin<TKey>, IdentityUserToken<TKey>, IdentityRoleClaim<TKey>>` and implements `IProtectedUserStore<TUser>`, and
- a role store that implements `IRoleClaimStore<TRole>`.

The method registers every Identity store interface against your store class. The [custom store sample](../Samples/RuntimeApps.Authentication.Sample.CustomStore/) shows an in-memory implementation.

## The user mapper

`IUserMapper<TUser, TUserDto>` has two methods:

| Method | Used by |
| --- | --- |
| `TUserDto ToDto(TUser user)` | Login, registration, account and user-get endpoints. |
| `TUser ToUser(TUserDto dto)` | The register endpoint only. |

Three ways to register one:

```cs
// 1. The built-in mapper for IdentityUserDto, or a DTO derived from IdentityUserDto<TKey>
.AddDefaultUserMapper<IdentityUserDto>()

// 2. Two delegates
.AddUserMapper<AppUserDto>(
    toDto: user => new AppUserDto { Id = user.Id, UserName = user.UserName, Email = user.Email, Name = user.Name },
    toUser: dto => new AppUser { UserName = dto.UserName, Email = dto.Email, Name = dto.Name })

// 3. A class (hand-written, or backed by any mapping library)
.AddUserMapper<AppUserDto, AppUserMapper>()
```

Registering a mapper for a DTO type replaces any earlier mapper for the same DTO, so the last call wins.

`DefaultIdentityUserMapper` copies `Id`, `UserName`, `Email`, `PhoneNumber` and `TwoFactorEnabled` to the DTO. For extra properties, derive from it and override the virtual `ToDto` and `ToUser`.

**`ToUser` is the registration path.** The built-in mapper deliberately does not copy `Id` or `TwoFactorEnabled`, so a client cannot choose its own key or switch on two-factor before an authenticator exists. Do the same in your own mapper, and copy only the properties a new user may set.

## Endpoints

This feature adds no routes. The mapper and managers are used by the endpoints of other features. The routes themselves are documented in [Authentication sessions](authentication-sessions.md), [Registration](registration.md), [Account management](account-management.md) and [User and role management](user-and-role-management.md).

## Notes for frontend developers

Every endpoint that returns a user returns the DTO the application's mapper produces. The default shape is:

```json
{
  "id": "5b0c...",
  "userName": "demo",
  "email": "demo@example.com",
  "phoneNumber": null,
  "twoFactorEnabled": false
}
```

A custom DTO adds or removes fields, so agree on the shape with the API developer. Property names are camelCase unless the application changes the JSON options. The type of `id` follows the key type of the application (`string`, number or GUID string).

## Configuration

`AddValidators(Action<IdentityOptions> configure = null)` registers Identity's `PasswordValidator`, `UserValidator` and `RoleValidator` when you have not, and applies `configure` to `IdentityOptions`:

```cs
.AddValidators(options => {
    options.Password.RequiredLength = 12;
    options.Password.RequireNonAlphanumeric = false;
    options.Lockout.MaxFailedAccessAttempts = 5;
    options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
    options.User.RequireUniqueEmail = true;
})
```

Everything else in `IdentityOptions` applies as it does in any Identity application. A few of those options matter for the library:

| Option | Effect here |
| --- | --- |
| `Password.*` | Enforced on registration, password change, password reset and password add. |
| `Lockout.*` | Password login counts failures and locks the account. Two-factor failures count too. See [Security](security.md#brute-force-protection). |
| `User.RequireUniqueEmail` | Identity rejects a second user with the same email. Set it to `true` unless you have a reason not to. |
| `SignIn.RequireConfirmedEmail` | Set to `true` by [`AddVerificationServices`](verification.md). Password login also refuses users whose email is not confirmed, whatever this option says. |

To replace a validator (for example to apply your own password rules), register it before `AddValidators` or `AddRuntimeAppsAuthentication`, as in the [custom validation sample](../Samples/RuntimeApps.Authentication.Sample.CustomValidation/).

## Extensibility

| Interface | What it does |
| --- | --- |
| `IUserMapper<TUser, TUserDto>` | Converts between the user entity and the API DTO. |
| `IUserManager<TUser>` | Create, update, delete, find users and read the user behind a `ClaimsPrincipal`. |
| `IUserPasswordManager<TUser>`, `IUserEmailManager<TUser>`, `IUserPhoneNumberManager<TUser>`, `IUserLoginManager<TUser>`, `IUserClaimManager<TUser>`, `IUserRoleManager<TUser>`, `IUserTwoFactorManager<TUser>`, `IUserLockoutManager<TUser>`, `IUserTokenManager<TUser>`, `IUserSecurityStampManager<TUser>` | The focused areas of user management. Depend on one of these instead of the whole manager. |
| `ISignInManager<TUser>` | Password, external and two-factor sign-in checks. |
| `IRoleManager<TRole>` | Role and role-claim management. |
| `IJwtProvider<TUser>` | Creates a JWT. See [JWT](jwt.md). |

The full catalog, with default implementations, is in [Extensibility](extensibility.md#identity-integration).

## Security notes

- **Shape the DTO deliberately.** The DTO is the public contract. Never put a password hash, security stamp, tokens or internal flags in it.
- **Keep `ToUser` narrow.** A client controls every field of the registration DTO. Copy only what a new user may set.
- **Keep one manager instance.** If you register your own managers, make the focused interfaces resolve to the same scoped instance as `UserManager<TUser>`. Separate instances would not share Identity's tracked state.
- **Lockout is on by default for new users** in Identity. Do not turn it off without another brute-force defense. See [Security](security.md).

## Related

- Samples: [custom model](../Samples/RuntimeApps.Authentication.Sample.CustomModel/), [custom store](../Samples/RuntimeApps.Authentication.Sample.CustomStore/), [custom validation](../Samples/RuntimeApps.Authentication.Sample.CustomValidation/).
- Next: [Entity Framework Core](entity-framework.md), then [Authentication sessions](authentication-sessions.md).
- [Extensibility](extensibility.md) · [Security](security.md) · [API conventions](api-conventions.md)
