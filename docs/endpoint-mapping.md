# Endpoint mapping

## Overview

Nothing is exposed until you map it. Most features have a **group method** that maps several endpoints at once, and a **single method** for each of those endpoints. Use the group method to get the whole feature, or the single methods to expose only what your application needs.

```cs
// Refresh and logout, but not logout from every device.
app.MapGroup("api/session")
    .MapRefreshApi<IdentityUser, string>()
    .MapLogoutApi<IdentityUser, string>();
```

Single methods behave like the group method for their endpoint: same route, name, access rule, origin check and rate limit policy.

## Rules

1. **Do not map an endpoint twice.** A group method and one of its single methods on the same route group create a duplicate. The application starts, but:
   - for an endpoint that has a name (login, registration, password, session, external login, two-factor, email change and current account), **every request to the application** fails with `500`, because endpoint names must be unique;
   - for an endpoint without a name (user lookup, user claims and roles, roles, role claims and `POST admin/users`), requests to that route fail with `500` (ambiguous match).
2. **Missing services fail at startup.** A single method throws while mapping when a service it needs is not registered. Group methods skip optional features (external login, two-factor, session revocation) instead. Map after you register all services.
3. **Each method protects itself.** Anonymous endpoints stay anonymous, account endpoints need a signed-in user, and administrator endpoints need the `Administrator` role or the policy you pass. Authorization on a parent group applies in addition.

## Methods

Routes are relative to the group you map the method on. The namespace is `RuntimeApps.Authentication.Endpoints.` followed by the name in the heading. Type arguments are omitted here.

### Authentication

`MapAuthenticationApi` maps the external login and two-factor endpoints only when those features are registered.

| Group method | Single method | Endpoint |
| --- | --- | --- |
| `MapAuthenticationApi` | `MapPasswordLoginApi` | `POST login` |
|  | `MapExternalLoginApi` (in `ExternalLogin`) | `POST login/external` |
|  | `MapTwoFactorLoginApi` (in `TwoFactor`) | `POST login/two-factor` |
|  | `MapTwoFactorSendApi` (in `TwoFactor`) | `POST login/two-factor/send` |

### Account

`MapAccountManagementApi` also calls `MapChangePasswordApi` and `MapAddPasswordApi` (see Password), and, when the feature is registered, the linked-login methods (see ExternalLogin) and the two-factor management methods (see TwoFactor). Use `mapChangePassword: false` or `mapAddPassword: false` if you map a password endpoint yourself on the same group.

| Group method | Single method | Endpoint |
| --- | --- | --- |
| `MapAccountManagementApi` | `MapGetAccountApi` | `GET /` |

### ExternalLogin

| Group method | Single method | Endpoint |
| --- | --- | --- |
|  | `MapExternalLoginApi` | `POST login/external` |
|  | `MapListExternalLoginsApi` | `GET logins` |
|  | `MapLinkExternalLoginApi` | `POST logins/link` |
|  | `MapUnlinkExternalLoginApi` | `POST logins/unlink` |

### TwoFactor

| Group method | Single method | Endpoint |
| --- | --- | --- |
|  | `MapTwoFactorLoginApi` | `POST login/two-factor` |
|  | `MapTwoFactorSendApi` | `POST login/two-factor/send` |
|  | `MapGetTwoFactorApi` | `GET two-factor` |
|  | `MapTwoFactorSetupApi` | `POST two-factor/methods/{method}/setup` |
|  | `MapTwoFactorConfirmApi` | `POST two-factor/methods/{method}/confirm` |
|  | `MapTwoFactorDisableApi` | `POST two-factor/disable` |
|  | `MapAdminTwoFactorApi` | `DELETE admin/users/{userId}/two-factor` |

### Password

| Group method | Single method | Endpoint |
| --- | --- | --- |
| `MapPasswordRecoveryApi` | `MapForgotPasswordApi` | `POST forgot-password` |
|  | `MapResetPasswordApi` | `POST reset-password` |
|  | `MapChangePasswordApi` | `POST password/change` |
|  | `MapAddPasswordApi` | `POST password` |

### Registration

| Group method | Single method | Endpoint |
| --- | --- | --- |
|  | `MapRegistrationApi` | `POST register` |
| `MapVerificationApi` | `MapVerifyRegistrationApi` | `POST register/verify` |
|  | `MapResendRegistrationApi` | `POST register/resend` |

### Session

| Group method | Single method | Endpoint |
| --- | --- | --- |
| `MapSessionApi` | `MapRefreshApi` | `POST refresh` |
|  | `MapLogoutApi` | `POST logout` |
|  | `MapLogoutAllApi` | `POST logout/all` |
|  | `MapAdminSessionApi` | `DELETE admin/users/{userId}/sessions` |

### EmailChange

| Group method | Single method | Endpoint |
| --- | --- | --- |
| `MapUpdateEmailApi` | `MapStartEmailChangeApi` | `POST email/change` |
|  | `MapVerifyEmailChangeApi` | `POST email/change/verify` |
|  | `MapResendEmailChangeApi` | `POST email/change/resend` |
|  | `MapUpdateUserEmailApi` | `PUT admin/users/{userId}/email` |

### Users

`MapAdminUserApi` maps the two-factor reset and the session endpoint when those features are registered. Use `mapTwoFactorReset: false` or `mapSessionRevocation: false` if you map one of them yourself.

| Group method | Single method | Endpoint |
| --- | --- | --- |
| `MapAdminUserApi` | `MapAdminCreateUserApi` | `POST admin/users` |
|  | `MapAdminTwoFactorApi` (in `TwoFactor`) | `DELETE admin/users/{userId}/two-factor` |
|  | `MapAdminSessionApi` (in `Session`) | `DELETE admin/users/{userId}/sessions` |
| `MapUserGetApi` | `MapUserByIdApi` | `GET {userId}` |
|  | `MapUserByNameApi` | `GET /?userName=` |
|  | `MapUserClaimGetApi` | `GET {userId}/claim` |
| `MapUserClaimManageApi` | `MapAddUserClaimApi` | `POST {userId}/claim` |
|  | `MapRemoveUserClaimApi` | `DELETE {userId}/claim` |
|  | `MapAddUserClaimsApi` | `POST {userId}/claim/bulk` |
|  | `MapRemoveUserClaimsApi` | `DELETE {userId}/claim/bulk` |
|  | `MapUserRoleGetApi` | `GET {userId}/Role` |
| `MapUserRoleManageApi` | `MapAddUserRolesApi` | `POST {userId}/Role` |
|  | `MapRemoveUserRolesApi` | `DELETE {userId}/Role` |
|  | `MapAddUserRoleApi` | `POST {userId}/Role/{roleName}` |
|  | `MapRemoveUserRoleApi` | `DELETE {userId}/Role/{roleName}` |

### Roles

| Group method | Single method | Endpoint |
| --- | --- | --- |
| `MapRoleGetApi` | `MapRoleByIdApi` | `GET {roleId}` |
|  | `MapRoleByNameApi` | `GET name/{roleName}` |
|  | `MapRoleListApi` | `GET /` |
| `MapRoleManageApi` | `MapCreateRoleApi` | `POST /` |
|  | `MapUpdateRoleApi` | `PUT /` |
|  | `MapDeleteRoleApi` | `DELETE {roleId}` |
|  | `MapRoleClaimGetApi` | `GET {roleId}/Claim` |
| `MapRoleClaimManageApi` | `MapAddRoleClaimApi` | `POST {roleId}/Claim` |
|  | `MapRemoveRoleClaimApi` | `DELETE {roleId}/Claim` |

## Related

- [API conventions](api-conventions.md): who can call what, status codes and the error shape.
- [Upgrading](upgrading.md#endpoint-registration): method names that changed since 2.x.
