# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Moving from one major version to the next may need code changes; see [Upgrading](docs/upgrading.md).

## [Unreleased]

### Added

- `AddExternalLoginProvider<TProvider>()` and `AddExternalLoginProvider<TProvider, TOptions>(configure)` on the builder register a custom external login provider with the same wiring as the built-in providers: the provider, the email trust policy and `IExternalLoginService<TUser>`. The Google, Facebook and Microsoft methods use the same registration path, so their behavior does not change. See [External login](docs/external-login.md#custom-providers).

### Changed

- Startup now fails when an `IExternalLoginProvider<TUser>` is registered without `IExternalLoginService<TUser>`. Before, the application started, trusted no provider email and created a second account for an existing user, and the link, unlink and list endpoints were not mapped. Register custom providers with `AddExternalLoginProvider<TProvider>()`. See [Upgrading](docs/upgrading.md#from-30-to-31).
- A warning is logged at startup when `IExternalLoginService<TUser>` is registered without an `IExternalLoginEmailTrustPolicy<TUser>`.
- Documentation: a custom provider must set `EmailTrustMode` on its result, because `Verified` trusts Google only, and `LoginInfo.ProviderKey` must be the provider's stable subject id. [Upgrading](docs/upgrading.md#custom-provider-keys) explains why 2.x hid a changing key.

## [3.0.0] - 2026-12-13

This release is a large step and contains breaking changes. Read [Upgrading](docs/upgrading.md) before moving an existing application to it.

### Added

- Feature-oriented layout: `Features`, `Identity`, `Endpoints`, `DependencyInjection` and `Shared` namespaces. See [Identity integration](docs/identity-integration.md).
- [Endpoint mapping](docs/endpoint-mapping.md): every endpoint has its own `Map...Api` method, so an application can expose only some endpoints of a feature. The group methods call them.
- `MapAccountManagementApi` can leave out the password endpoints: `mapChangePassword: false` removes `POST password/change` and `mapAddPassword: false` removes `POST password`. Both default to `true`, so nothing changes unless you opt out.
- Target frameworks `net10.0` and `net11.0` for the `RuntimeApps.Authentication` and `RuntimeApps.Authentication.EF` packages.
- [Session issuers](docs/authentication-sessions.md): JWT and cookie sessions behind one abstraction, with [JWT options validation](docs/jwt.md) at startup and [cookie sessions](docs/cookie-sessions.md) with a request origin check for cookie-authenticated endpoints.
- [Refresh tokens](docs/refresh-tokens.md) with rotation, reuse detection, and an EF Core store (`RuntimeApps.Authentication.EF`).
- A [verification engine](docs/verification.md): hashed opaque handles, encrypted codes and destination-bound requests, with an EF Core store.
- [Registration](docs/registration.md) with email verification, [forgot password](docs/forgot-password.md), [email change](docs/email-change.md) (by the user and by an administrator) and [account management](docs/account-management.md) with re-authentication.
- [Two-factor authentication](docs/two-factor.md): authenticator app, extensible delivery methods, challenge store and administrator reset.
- [External login](docs/external-login.md) with configurable email-trust modes per provider.
- [Account status policy and session revocation](docs/account-status-and-session-revocation.md).
- [Rate limiting](docs/rate-limiting.md): policies for the sensitive endpoints and a built-in in-process limiter (off by default).
- [Authentication events](docs/authentication-events.md): event sinks, a stable event envelope and metrics.
- [User and role management](docs/user-and-role-management.md): endpoints for claims, roles and administrator provisioning, plus administrator endpoints to reset two-factor and end sessions.
- `EmailVerification` sample with MailKit; the other samples print outgoing messages to the console.
- NuGet package metadata (description, license, readme, repository) and XML documentation in both packages.
- A documentation set under [`docs`](docs/README.md), a rewritten [ReadMe](ReadMe.md), [Security policy](SECURITY.md) and [Contributing guide](CONTRIBUTING.md).

### Changed

- The user, role and claim endpoints have Swagger tags and summaries.
- **Breaking:** types moved to new namespaces. See the mapping in [Upgrading](docs/upgrading.md#namespace-changes).
- **Breaking:** the endpoint registration methods changed: `MapLoginApi` is now part of `MapAuthenticationApi`, `MapRegisterApi` became `MapRegistrationApi`, and `MapAccountApi` became `MapAccountManagementApi`. See [Upgrading](docs/upgrading.md#endpoint-registration).
- **Breaking:** `IUserManager<TUser>` keeps only the user lifecycle methods; the others moved to focused interfaces. See [Upgrading](docs/upgrading.md#manager-interfaces).
- **Breaking:** signatures changed on `IUserAccountService<TUser>`, `IExternalLoginProvider<TUser>`, `IJwtProvider<TUser>`, `JwtProvider<TUser, TKey>` and `ISignInManager<TUser>`. See [Upgrading](docs/upgrading.md#changed-signatures).
- **Breaking:** registration now starts an email verification instead of returning a session immediately.
- **Breaking:** login failures answer one uniform `401`, and a failed password now counts toward account lockout.
- **Breaking:** the token model (`Token`) gained refresh, session, verification and two-factor members. Members that do not apply are omitted from the JSON.
- `UseJwt` now validates the JWT bearer options at startup and rejects unsafe settings. See [JWT](docs/jwt.md).
- The user, claim and role `Map...Api` methods throw at startup when a service they need is not registered.
- `RuntimeAppsUserManager<TUser>` is the single scoped implementation behind `IUserManager<TUser>` and its focused interfaces.

### Security

- Login, registration, forgot password and refresh answer in a way that does not reveal whether an account exists. Timing differences are a documented limitation; see [Account enumeration](docs/security.md#account-enumeration).
- State-changing endpoints check the request origin when the cookie session issuer is registered.
- Refresh tokens are stored as SHA-256 hashes; verification codes are stored encrypted and compared in constant time.
- Registration no longer lets an attacker pre-register an address and keep the password: registering again for an unconfirmed address replaces its password, security stamp, user name and phone number after the new verification exists, under an Identity concurrency check, and fails closed with the standard `202` on a conflict. See [Registration](docs/registration.md#security-notes).
- A failing mail sender no longer turns `register` into a `500` for new addresses only (which revealed that the address was not registered). The failure is logged and the standard `202` is returned, as `forgot password` already does. `RegistrationService` gained an optional trailing `ILogger` constructor parameter.
- **Breaking:** the user and role management endpoints (`MapUserGetApi`, `MapUserClaimGetApi`/`ManageApi`, `MapUserRoleGetApi`/`ManageApi`, `MapRoleGetApi`/`ManageApi`, `MapRoleClaimGetApi`/`ManageApi`) now require the `Administrator` role by default, or the policy passed as the new `authorizationPolicy` parameter, like `MapAdminUserApi`. Mapping them on a group without authorization no longer exposes users, roles and privilege escalation. The role and claim authorization samples pass named policies. See [Upgrading](docs/upgrading.md).
- **Breaking:** `MapUserRoleManageApi<TUser>` became `MapUserRoleManageApi<TUser, TRole>`. Adding roles (`POST {userId}/Role` and `POST {userId}/Role/{roleName}`) now checks that every named role exists through `IRoleManager<TRole>` and answers `400` `InvalidRoles` without changing anything otherwise, instead of reaching the Identity store with an unknown role name. Update the call, for example `MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>()`.
- See [Security](docs/security.md) for the overall model and the known limitations.

## [2.1.0] - 2026-10-07

### Changed

- Package reference of `Microsoft.AspNetCore.Identity.EntityFrameworkCore` in `RuntimeApps.Authentication.EF` changed from `10.0.12` to `9.0.0`.

## [2.0.0] - 2026-10-07

### Added

- `IUserMapper<TUser, TUserDto>`, `DefaultIdentityUserMapper` and `DelegateUserMapper`, with `AddUserMapper` and `AddDefaultUserMapper` on the builder.
- `global.json` pinning the SDK.

### Changed

- **Breaking:** target framework `net7.0` → `net10.0`; Microsoft packages `7.0.0` → `10.0.12`, `Google.Apis.Auth` `1.57.0` → `1.77.0`.
- **Breaking:** AutoMapper is no longer used. The AutoMapper-based `IdentityUserMapper` was removed; use `IUserMapper` instead.
- Endpoint registration classes were updated to resolve `IUserMapper`.

## [1.0.0] - 2024-02-04

### Added

- First release: ASP.NET Core Identity integration with minimal API endpoints for login, registration, external login (Google, Facebook, Microsoft), password management, users, roles and claims, with JWT authentication. Target framework `net7.0`.

[Unreleased]: https://github.com/RuntimeApps/RuntimeApps.Authentication/compare/3.0.0...HEAD
[3.0.0]: https://github.com/RuntimeApps/RuntimeApps.Authentication/compare/2.1.0...3.0.0
[2.1.0]: https://github.com/RuntimeApps/RuntimeApps.Authentication/compare/2.0.0...2.1.0
[2.0.0]: https://github.com/RuntimeApps/RuntimeApps.Authentication/compare/1.0.0...2.0.0
[1.0.0]: https://github.com/RuntimeApps/RuntimeApps.Authentication/releases/tag/1.0.0
