# Upgrading

How to move an existing application between versions of `RuntimeApps.Authentication`. Releases are listed in the [Changelog](../CHANGELOG.md).

> This guide was written from a comparison of the released versions with the current source. The code snippets have not been compiled or run against a real application. Treat them as a starting point and let your build tell you what is left.

## Contents

- [Before you start](#before-you-start)
- [From 3.0 to 3.1](#from-30-to-31)
- [From 2.x to 3.0](#from-2x-to-30)
  - [Target framework and packages](#target-framework-and-packages)
  - [Namespace changes](#namespace-changes)
  - [Manager interfaces](#manager-interfaces)
  - [Changed signatures](#changed-signatures)
  - [Endpoint registration](#endpoint-registration)
  - [Behavior changes that affect clients](#behavior-changes-that-affect-clients)
  - [Behavior changes that affect the server](#behavior-changes-that-affect-the-server)
  - [Database](#database)
  - [Checklist](#checklist)
- [From 1.x to 2.0](#from-1x-to-20)
- [Getting help](#getting-help)

## Before you start

1. Read the [Changelog](../CHANGELOG.md) entry for every version between yours and the target.
2. Move to the target in a branch and let the compiler list what changed. Most breaking changes are namespaces and method names, and they show up as build errors.
3. Test the sign-in flows of your clients (login, refresh, logout, registration and password reset) against a copy of your data before you deploy.
4. Keep your Identity tables as they are. No version of this library changes them. See [Database](#database).

## From 3.0 to 3.1

### Custom external login providers

If your application has a custom `IExternalLoginProvider<TUser>`, change how you register it. 3.0 documented registering the provider by hand. Registering only the provider compiles and starts, but leaves it without the email trust policy and `IExternalLoginService<TUser>`. The account service then trusts no provider email and creates a **second account** for a user who already has one. The link, unlink and list endpoints are not mapped. Registering the service by hand without a trust policy has the same effect on email trust.

3.1 refuses to start in that state. The message names the missing service. Replace the manual registration:

```cs
// 3.0
builder.Services.TryAddEnumerable(ServiceDescriptor.Transient<IExternalLoginProvider<IdentityUser<int>>, MyProvider>());

// 3.1
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
    .AddExternalLoginProvider<MyProvider>();
```

Then check two things in the provider. The new method does not change either:

- **`EmailTrustMode`.** Set it on the `ExternalLoginProviderResult` (`Always` only when the provider verifies emails, otherwise `Never`). The default `Verified` trusts Google only. See [External login](external-login.md#custom-providers).
- **`LoginInfo.ProviderKey`.** It must be the provider's stable subject id. See [From 2.x to 3.0](#custom-provider-keys).

A warning is also logged at startup when `IExternalLoginService<TUser>` is registered without an `IExternalLoginEmailTrustPolicy<TUser>`, because the default service then trusts no provider email.

The built-in Google, Facebook and Microsoft registrations behave as before.

## From 2.x to 3.0

3.0 reorganized the library around features and added many features. It is a major version; expect to touch your startup code and, for some clients, how they handle sign-in answers.

### Target framework and packages

- `RuntimeApps.Authentication` and `RuntimeApps.Authentication.EF` target `net10.0` and `net11.0`. Applications on `net10.0` stay supported. Earlier frameworks are not.
- Keep the Microsoft packages of your application on a version that matches your framework. The library references the Microsoft packages for each framework it targets; a mismatch shows as a package downgrade warning or error.

### Namespace changes

Types keep their names but live in new namespaces. Update your `using` directives.

| Type (examples) | 2.x namespace | 3.0 namespace |
| --- | --- | --- |
| `RuntimeAppsAuthenticationBuilder<,,>`, `AuthenticationBuilderExtensions` | `RuntimeApps.Authentication` / `.Extensions` | `RuntimeApps.Authentication.DependencyInjection` |
| `IUserManager<>`, `IRoleManager<>`, `ISignInManager<>`, `IUserMapper<,>`, `IJwtProvider<>` | `RuntimeApps.Authentication.Interface` | `RuntimeApps.Authentication.Identity.Contracts` |
| `RuntimeAppsUserManager<>`, `RuntimeAppsRoleManager<>`, `RuntimeAppsSignInManager<>`, `DefaultIdentityUserMapper<,,>`, `DelegateUserMapper<,>` | `RuntimeApps.Authentication.Service` | `RuntimeApps.Authentication.Identity` |
| `IdentityUserDto<>` | `RuntimeApps.Authentication.Model` | `RuntimeApps.Authentication.Identity.Models` |
| `IUserAccountService<>`, `UserLoginModel`, `ChangePasswordModel`, `JwtProvider<,>` | `Interface` / `Model` / `Service` | `RuntimeApps.Authentication.Features.Account.*` |
| `RegisterUserModel<>` | `RuntimeApps.Authentication.Model` | `RuntimeApps.Authentication.Features.Registration.Models` |
| `IExternalLoginProvider<>`, `ExternalAuthModel`, `GoogleExternalLoginOption<>` and the other provider options | `Interface` / `Model` | `RuntimeApps.Authentication.Features.ExternalLogin.*` |
| `Token`, `Result`, `Result<>`, `ApiResult`, `ResultCode`, `ClaimDto` | `RuntimeApps.Authentication.Model` | `RuntimeApps.Authentication.Shared.Models` |
| `FacebookExternalLoginProvider<>`, `GoogleExternalLoginProvider<>`, `MicrosoftExternalLoginProvider<>` | `RuntimeApps.Authentication.Service.ExternalLoginProviders` | `RuntimeApps.Authentication.Features.ExternalLogin.Providers` |
| `FacebookUserData`, `FacebookPicture`, `FacebookPictureData` | `RuntimeApps.Authentication.Model.Facebook` | `RuntimeApps.Authentication.Features.ExternalLogin.Models.Facebook` |
| `UserRegisterModel<,>` | `RuntimeApps.Authentication.Model` | `RuntimeApps.Authentication.Features.Account.Models` |
| `AddEfStores` (EF package) | `RuntimeApps.Authentication.EF.Extensions` | `RuntimeApps.Authentication.EF.DependencyInjection` |
| `IdentityResultExtensions`, `ResultExtensions`, `ValidationProblemFactory` | `RuntimeApps.Authentication.Extensions` | `RuntimeApps.Authentication.Shared.Extensions` |
| Endpoint registration classes | `RuntimeApps.Authentication.Controller` | `RuntimeApps.Authentication.Endpoints.*` (one namespace per area, see [Endpoint mapping](endpoint-mapping.md)) |

The extension methods are in the same places by name, so after fixing the `using` lines they resolve as before. Use your IDE's "add missing using" to do most of the work.

### Manager interfaces

In 2.x, `IUserManager<TUser>` exposed almost every user operation. In 3.0 it keeps `GetUserAsync`, `CreateAsync`, `UpdateAsync`, `DeleteAsync`, `FindByIdAsync` and `FindByNameAsync`. The other methods moved to focused interfaces. It does not inherit them, so code that calls a moved method must inject the interface that now has it. All of them resolve to the same scoped `RuntimeAppsUserManager<TUser>`.

| Methods (examples) | 3.0 interface |
| --- | --- |
| `CheckPasswordAsync`, `ChangePasswordAsync`, `AddPasswordAsync`, `RemovePasswordAsync`, password reset | `IUserPasswordManager<TUser>` |
| `FindByEmailAsync`, `SetEmailAsync`, `ChangeEmailAsync`, `ConfirmEmailAsync` and their tokens | `IUserEmailManager<TUser>` |
| `SetPhoneNumberAsync`, `ChangePhoneNumberAsync` and its token | `IUserPhoneNumberManager<TUser>` |
| `AddLoginAsync`, `FindByLoginAsync`, `GetLoginsAsync`, `RemoveLoginAsync` | `IUserLoginManager<TUser>` |
| Claim methods and `GetUsersForClaimAsync` | `IUserClaimManager<TUser>` |
| Role methods and `GetUsersInRoleAsync` | `IUserRoleManager<TUser>` |
| Two-factor tokens, authenticator key, `SetTwoFactorEnabledAsync`, `RegisterTokenProvider` | `IUserTwoFactorManager<TUser>` |
| Lockout and failed-access methods | `IUserLockoutManager<TUser>` |
| `GetAuthenticationTokenAsync`, `SetAuthenticationTokenAsync`, `RemoveAuthenticationTokenAsync` | `IUserTokenManager<TUser>` |

`GetUserId` and `GetUserName` are on none of these interfaces. Read the claim from the `ClaimsPrincipal`, or call them on `UserManager<TUser>`.

```csharp
// 2.x
public class PasswordChecker(IUserManager<IdentityUser> users) {
    public Task<bool> CheckAsync(IdentityUser user, string password) => users.CheckPasswordAsync(user, password);
}

// 3.0
public class PasswordChecker(IUserPasswordManager<IdentityUser> users) {
    public Task<bool> CheckAsync(IdentityUser user, string password) => users.CheckPasswordAsync(user, password);
}
```

### Changed signatures

These matter if you implement, call or construct the types yourself.

| Type | 2.x | 3.0 |
| --- | --- | --- |
| `IUserAccountService<TUser>` | `RegisterAsync(user, password)` | Removed. Registration is the two-step flow in [Registration](registration.md); the interface has `CompleteRegistrationAsync(user)` to issue the session. |
| `IUserAccountService<TUser>` | `LoginAsync`, `ExternalLoginAsync` | Take an optional `CancellationToken`. |
| `IExternalLoginProvider<TUser>` | `Task<(TUser, UserLoginInfo)> ValidateAsync(token)` | `Task<ExternalLoginProviderResult<TUser>> ValidateAsync(token, cancellationToken)` |
| `IJwtProvider<TUser>` | `GenerateTokenAsync(user)` | `GenerateTokenAsync(user, cancellationToken)` |
| `JwtProvider<TUser, TKey>` constructor | `IOptions<JwtBearerOptions>` | `JwtBearerOptions` |
| `ISignInManager<TUser>` | `TwoFactorRecoveryCodeSignInAsync` | Removed. There are no recovery codes, see [Two-factor](two-factor.md). |

### Endpoint registration

| 2.x method | 3.0 method | Notes |
| --- | --- | --- |
| `MapLoginApi<TUser, TUserDto, TKey>` | `MapAuthenticationApi<TUser, TUserDto, TKey>` | Maps `login` and `login/external`, and the two-factor login endpoints when two-factor is registered. See [Authentication sessions](authentication-sessions.md). |
| `MapRegisterApi<TUser, TUserDto, TKey>` | `MapRegistrationApi<TUser, TUserDto, TKey>` and `MapVerificationApi<TUser, TUserDto, TKey>` | Registration is now a two-step flow. See [Registration](registration.md). |
| `MapAccountApi<TUser, TUserDto, TKey>` | `MapAccountManagementApi<TUser, TUserDto, TKey>` | Same area (profile, password), with more endpoints. See [Account management](account-management.md). `POST password/change` and `POST password` are mapped by default and can be left out with `mapChangePassword: false` and `mapAddPassword: false`. |
| `MapUserGetApi`, `MapRoleGetApi`, `MapRoleManageApi`, `MapRoleClaimGetApi`, `MapRoleClaimManageApi`, `MapUserRoleGetApi`, `MapUserRoleManageApi`, `MapUserClaimGetApi`, `MapUserClaimManageApi` | Same names | See [User and role management](user-and-role-management.md). They now require the `Administrator` role or a policy you pass. `MapUserRoleManageApi` gained a second type argument, the role type: `MapUserRoleManageApi<TUser, TRole>`. |

New registration methods exist for features you may want: `MapSessionApi` (refresh, logout), `MapPasswordRecoveryApi`, `MapUpdateEmailApi`, `MapUpdateUserEmailApi`, `MapAdminUserApi`. Nothing new is mapped unless you map it. Each endpoint of a group method can also be mapped on its own; see [Endpoint mapping](endpoint-mapping.md).

For example, a 2.x group that mapped login and registration:

```csharp
app.MapGroup("api")
    .MapLoginApi<IdentityUser<int>, IdentityUserDto<int>, int>()
    .MapRegisterApi<IdentityUser<int>, IdentityUserDto<int>, int>();
```

becomes:

```csharp
app.MapGroup("api")
    .MapAuthenticationApi<IdentityUser<int>, IdentityUserDto<int>, int>()
    .MapRegistrationApi<IdentityUser<int>, IdentityUserDto<int>, int>()
    .MapVerificationApi<IdentityUser<int>, IdentityUserDto<int>, int>();
```

`MapRegistrationApi` and `MapVerificationApi` need [verification](verification.md) to be registered. The full, current service registration is in the [ReadMe quick start](../ReadMe.md#quick-start); JWT settings are described in [JWT](jwt.md).

### Behavior changes that affect clients

Tell the people who write your frontend about these.

| Area | 2.x | 3.0 |
| --- | --- | --- |
| Login failure | A `400` validation problem listing errors. | One `401` with `code: "authentication_failed"` for every cause (wrong password, unknown user, unconfirmed email, lockout, blocked account). |
| Login with a second factor enabled | Not available. | `202` with a challenge when the account has two-factor on. See [Two-factor](two-factor.md). |
| Registration | Returned the user and a token at once. | Returns `202` with a verification handle. The user gets a code, and `POST register/verify` returns the session. See [Registration](registration.md). |
| Token JSON | `authenticationToken` and `expireDate`. | The same, plus optional `refreshToken`, `refreshTokenExpireDate`, `sessionId`, and members for verification and two-factor. Members that do not apply are left out, so clients that read the two old fields keep working. |
| Refresh and logout | Not provided. | `POST refresh`, `POST logout`, `POST logout/all` when you enable [refresh tokens](refresh-tokens.md). |
| Rate limits | None. | `429` with `Retry-After` when you turn rate limiting on. See [Rate limiting](rate-limiting.md). |
| Cookie mode | Not available. | Available. Browser requests that change state must carry a trusted `Origin` header. See [Cookie sessions](cookie-sessions.md). |
| Looking up a user | The DTO. | `404` when the user does not exist. |

### Behavior changes that affect the server

- **Account lockout.** A wrong password now counts toward lockout (it did not in 2.x). A user who fails too often is locked out under your Identity lockout options. Check those options.
- **Email must be confirmed to sign in.** Accounts you seed or import with `EmailConfirmed = false` cannot sign in. Set it when you seed. The README quick start shows this.
- **JWT options are validated at startup.** The application fails to start if signing or validation settings are missing or unsafe. Read [JWT](jwt.md) and fix the reported settings rather than turning the checks off.
- **Account status policy.** A default policy decides which accounts may sign in, refresh and complete registration. See [Account status and session revocation](account-status-and-session-revocation.md).
- **User and role endpoints check their services at startup.** Mapping them now fails when a manager (or, for user lookup, the user mapper) they need is not registered, instead of failing on a later request.
- **One scoped user manager.** `IUserManager<TUser>` and the focused interfaces resolve to the same scoped `RuntimeAppsUserManager<TUser>`. If you registered your own manager, see [Extensibility](extensibility.md) for the registration rules.
- **Registration of an unconfirmed address replaces its password.** Registering again for an address whose account is not confirmed now replaces the account's password, user name and phone number with the new submission once the new code exists, and earlier codes stop working. This closes pre-registration takeover. Delete unconfirmed accounts that an earlier version created. If you use a custom user store, it must enforce `ConcurrencyStamp`. See [Registration](registration.md#security-notes).
- **Registration hides sender failures.** A failing mail sender no longer produces a `500` from `register`; the failure is logged and the caller gets the standard `202`. Monitor the log, because clients can no longer see the failure. See [Registration](registration.md#security-notes).
- **External login.** Providers now need their client secret and email-trust mode configured. See [External login](external-login.md).
- <a id="custom-provider-keys"></a>**Custom provider keys.** 2.x looked up the account by the provider key and, when that found nothing, by email without any trust check. A custom provider that returned a token, or any value that changes between logins, as `LoginInfo.ProviderKey` therefore still signed users in to the right account, and nobody noticed. 3.0 finds an account by email only when the email is trusted, so such a provider now creates a new account on every login (or, with trusted email, adds another login to the existing account). Make the provider return the provider's stable subject id (for OpenID Connect, the `sub` claim). Accounts that were created with a token as the key need their login rows corrected, because the stored keys do not match any later login.
- **User and role endpoints now require the `Administrator` role.** `MapUserGetApi`, `MapUserClaimGetApi`/`ManageApi`, `MapUserRoleGetApi`/`ManageApi`, `MapRoleGetApi`/`ManageApi` and `MapRoleClaimGetApi`/`ManageApi` used to add no authorization. They now do, and take an optional `authorizationPolicy`. If you protected a group with your own policy or role, register it as a named policy and pass its name to the method, and remove the `RequireAuthorization` on the group (it would apply in addition). Groups that were mapped without authorization are now closed to non-administrators. See [User and role management](user-and-role-management.md#security-notes).

### Database

- The Identity tables are not changed by this library.
- Features that persist data are opt-in and ship as EF entity configurations: refresh tokens, verification requests and two-factor challenges. Add the entities you use to your `DbContext` and create a migration. See [Entity Framework Core](entity-framework.md).
- You own the migrations. Review them before applying; adding an entity must not alter your Identity tables.

### Checklist

- [ ] Project targets `net10.0` or `net11.0`; package references are consistent.
- [ ] `using` directives updated; the project builds.
- [ ] Code that used moved `IUserManager<TUser>` methods injects the focused interface.
- [ ] Custom external login providers, JWT providers and account services match the new signatures.
- [ ] Custom external login providers return a stable subject id as `LoginInfo.ProviderKey` and set `EmailTrustMode`.
- [ ] Login, registration and account endpoints are mapped with the new method names.
- [ ] Seeded and imported users have `EmailConfirmed` set as you intend.
- [ ] JWT settings pass startup validation.
- [ ] Every user and role group has `RequireAuthorization(...)`.
- [ ] If you use cookies: trusted origins are configured.
- [ ] EF migrations created for the features you enabled and reviewed.
- [ ] Clients handle `401` on login, the registration verification step and, if enabled, `202` for two-factor.
- [ ] Rate limiting and an event sink are configured for production if you want them.

## From 1.x to 2.0

2.0 raised the target framework and removed AutoMapper.

1. **Framework.** `net7.0` → `net10.0`, and the Microsoft packages to the 10.x line. Move the application first.
2. **AutoMapper is gone.** The AutoMapper-based `IdentityUserMapper` was removed, together with the AutoMapper package references. Replace profiles with an `IUserMapper<TUser, TUserDto>`:
   - Use `AddDefaultUserMapper<TUserDto>()` when the DTO derives from `IdentityUserDto<TKey>` and property names match.
   - Use `AddUserMapper<TUserDto>(toDto, toUser)` with two delegates for a simple custom mapping.
   - Use `AddUserMapper<TUserDto, TMapper>()` with your own class for anything else.
3. **Your own AutoMapper use is unaffected.** If your application uses AutoMapper itself, add the package to your project; the library no longer brings it in.

Then continue with [From 2.x to 3.0](#from-2x-to-30). You can move directly from 1.x to 3.0 by applying both sections.

## Getting help

If something in this guide is wrong or missing, please [open an issue](https://github.com/RuntimeApps/RuntimeApps.Authentication/issues) with the versions you are moving between and the build or runtime message you got.
