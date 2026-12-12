# User and role management

Endpoints for administrators and back-office tools: look up users, manage roles, assign roles and claims to users, manage role claims, and create users on someone's behalf.

> **These endpoints require the `Administrator` role by default.** Every `Map*` method here protects its endpoints with the role `Administrator`, or with the policy whose name you pass as `authorizationPolicy`. Authorization on a parent group is applied in addition, so a group that requires another policy needs that policy passed to the method instead. See [Security notes](#security-notes).

## Contents

- [Overview](#overview)
- [Requirements and dependencies](#requirements-and-dependencies)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Endpoints](#endpoints)
- [Notes for frontend developers](#notes-for-frontend-developers)
- [Configuration](#configuration)
- [Extensibility](#extensibility)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

The feature is a set of independent `Map*` extension methods. Map only the ones you need, each on its own route group. Each method takes an optional `authorizationPolicy`; without it the caller must be in the role `Administrator`.

| Method | Purpose | Built-in authorization |
| --- | --- | --- |
| `MapUserGetApi<TUser, TUserDto>` | Find a user by id or user name. | Role `Administrator` or your named policy |
| `MapRoleGetApi<TRole>` | List roles; find a role by id or name. | Role `Administrator` or your named policy |
| `MapRoleManageApi<TRole>` | Create, update and delete roles. | Role `Administrator` or your named policy |
| `MapRoleClaimGetApi<TRole>` | Read a role's claims. | Role `Administrator` or your named policy |
| `MapRoleClaimManageApi<TRole>` | Add and remove role claims. | Role `Administrator` or your named policy |
| `MapUserRoleGetApi<TUser>` | Read a user's roles. | Role `Administrator` or your named policy |
| `MapUserRoleManageApi<TUser, TRole>` | Add and remove a user's roles. | Role `Administrator` or your named policy |
| `MapUserClaimGetApi<TUser>` | Read a user's claims. | Role `Administrator` or your named policy |
| `MapUserClaimManageApi<TUser>` | Add and remove a user's claims, singly or in bulk. | Role `Administrator` or your named policy |
| `MapAdminUserApi<TUser, TUserDto, TKey>` | Create a user without sign-in; reset two-factor; end all sessions. | Role `Administrator` or your named policy |

The `Get` and `Manage` split lets you give read-only staff a view policy and keep changes behind a stricter one.

## Requirements and dependencies

- [Identity integration](identity-integration.md): `AddRuntimeAppsAuthentication<TUser, TRole, TKey>()` registers `IUserManager<TUser>`, `IUserRoleManager<TUser>`, `IUserClaimManager<TUser>` and `IRoleManager<TRole>`.
- A user mapper (`IUserMapper<TUser, TUserDto>`, for example `AddDefaultUserMapper<TUserDto>()`) for `MapUserGetApi` and `MapAdminUserApi`.
- An authentication scheme, so that `RequireAuthorization` has a user to evaluate: [JWT](jwt.md) or [cookie sessions](cookie-sessions.md).
- Optional: [session revocation](account-status-and-session-revocation.md). When `ISessionRevocationService<TUser>` is registered, role and user-claim changes invalidate the target user's access tokens. `MapAdminUserApi` maps the session endpoint only when it is registered.
- Optional: [two-factor](two-factor.md), for the administrator reset endpoint.
- Optional: [authentication events](authentication-events.md), for an audit trail of role and claim changes.

## Quick start

With no further setup, the endpoints accept callers in the role `Administrator`. To let other roles or claims use them, define a named policy and pass it to the method. This follows the role-based sample:

```csharp
builder.Services.AddAuthorization(options => {
    options.AddPolicy("UserViewer",  p => p.RequireRole("UserViewer", "UserManager"));
    options.AddPolicy("UserManager", p => p.RequireRole("UserManager"));
});

// ...

app.MapGroup("api/user")
    .MapUserGetApi<IdentityUser<int>, IdentityUserDto<int>>("UserViewer");

app.MapGroup("api/role")
    .MapRoleGetApi<IdentityRole<int>>("UserViewer");

app.MapGroup("api/user")
    .MapUserRoleGetApi<IdentityUser<int>>("UserManager")
    .MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>("UserManager");
```

A claim-based variant is in the `ClaimAuthorize` sample, which builds policies with `policy.RequireClaim(type, values)` and maps the user, role, role-claim and user-claim endpoints each behind its own policy.

For administrator provisioning, use the built-in guard:

```csharp
app.MapGroup("api")
    .MapAdminUserApi<IdentityUser<int>, IdentityUserDto<int>, int>("Admin");
```

`"Admin"` is a policy name you registered. Leave the argument out to require the role `Administrator`.

## How it works

- Every endpoint resolves services from the request scope and never touches Identity types directly. Lookups go through `IUserManager<TUser>` and `IRoleManager<TRole>`.
- A user id that does not exist returns 404. Validation failures return 400 with a problem body (`InvalidRole`, `InvalidClaim`, `InvalidClaims`, `InvalidRoles`, `InvalidUser`). Failures reported by Identity (for example a duplicate role name) return 400 through the library's public error shape, which does not expose raw Identity error details.
- Every manage group applies the [trusted origin check](security.md) when the cookie session issuer is registered. `Get` groups do not need it, because they do not change state.
- After a successful role or user-claim change, the endpoint publishes one event per distinct role or claim type, with the target user as the subject, and then invalidates the user's access tokens when `ISessionRevocationService<TUser>` is registered. Events and revocation are optional services; without them the change is still applied.
- Each endpoint checks cancellation before it starts work. The token invalidation after a change deliberately runs with `CancellationToken.None`, so that a client disconnect cannot leave the change applied and the old tokens valid.

## Endpoints

Paths are relative to the group you map the method on. Status codes beyond those listed (401, 403) come from the authorization you apply.

### Users (`MapUserGetApi`)

| Endpoint | Description | Responses |
| --- | --- | --- |
| `GET {userId}` | Find a user by id. | 200 `TUserDto` (built by the user mapper); 404 |
| `GET /?userName={name}` | Find a user by user name. | 200 `TUserDto`; 404 |

### Roles (`MapRoleGetApi`, `MapRoleManageApi`)

| Endpoint | Description | Responses |
| --- | --- | --- |
| `GET {roleId}` | Find a role by id. | 200 role entity; 404 |
| `GET name/{roleName}` | Find a role by name. | 200 role entity; 404 |
| `GET /` | List all roles. | 200 |
| `POST /` | Create a role. Body `{ "role": { ... } }`. | 200; 400 |
| `PUT /` | Update a role. Same body. | 200; 400 |
| `DELETE {roleId}` | Delete a role. | 200; 400; 404 |

The role endpoints read and write the **role entity** (`TRole`) itself, not a DTO. For `IdentityRole<TKey>` that is `id`, `name`, `normalizedName` and `concurrencyStamp`. See [Security notes](#security-notes) if you use a custom role type.

### Role claims (`MapRoleClaimGetApi`, `MapRoleClaimManageApi`)

| Endpoint | Description | Responses |
| --- | --- | --- |
| `GET {roleId}/Claim` | List a role's claims as `[{ "type", "value" }]`. | 200; 404 |
| `POST {roleId}/Claim` | Add a claim. Body `{ "type": "...", "value": "..." }`. | 200; 400 `InvalidClaim`; 404 |
| `DELETE {roleId}/Claim` | Remove a claim. Same body. | 200; 400 `InvalidClaim`; 404 |

`type` must not be blank and `value` must not be null (an empty string is accepted).

### User roles (`MapUserRoleGetApi`, `MapUserRoleManageApi`)

| Endpoint | Description | Responses |
| --- | --- | --- |
| `GET {userId}/Role` | List a user's role names. | 200 `string[]`; 404 |
| `POST {userId}/Role` | Add several roles. Body `{ "roles": ["A", "B"] }`. Every role must exist; nothing is assigned otherwise. | 200; 400 `InvalidRoles`; 404 |
| `DELETE {userId}/Role` | Remove several roles. Same body. | 200; 400 `InvalidRoles`; 404 |
| `POST {userId}/Role/{roleName}` | Add one role. The role must exist. | 200; 400 `InvalidRoles`; 404 |
| `DELETE {userId}/Role/{roleName}` | Remove one role. | 200; 400; 404 |

The bulk body needs at least one role and every name must be non-blank. 400 also covers Identity refusing the change, such as removing a role the user does not have. Both add endpoints first check, through `IRoleManager<TRole>`, that every named role exists (`RoleExistsAsync`, which uses Identity's name normalization). If one does not, the answer is `400` `InvalidRoles` with the generic message "One or more of the roles do not exist.", and nothing is assigned, so a typo in a bulk request cannot cause a partial assignment or an Identity store exception. The check comes after the `404` for an unknown user. A role deleted between the check and the write still fails in the store. Create roles first (see the role endpoints).

### User claims (`MapUserClaimGetApi`, `MapUserClaimManageApi`)

| Endpoint | Description | Responses |
| --- | --- | --- |
| `GET {userId}/claim` | List a user's claims. | 200; 404 |
| `POST {userId}/claim` | Add one claim (`ClaimDto`). | 200; 400 `InvalidClaim`; 404 |
| `DELETE {userId}/claim` | Remove one claim. | 200; 400 `InvalidClaim`; 404 |
| `POST {userId}/claim/bulk` | Add several. Body `{ "claims": [ { "type", "value" } ] }`. | 200; 400 `InvalidClaims`; 404 |
| `DELETE {userId}/claim/bulk` | Remove several. Same body. | 200; 400 `InvalidClaims`; 404 |

A bulk body needs at least one claim and every claim must be valid, otherwise nothing is changed and the answer is 400.

### Administrator provisioning (`MapAdminUserApi`)

The group is `admin/users` under the group you map it on. It requires the role `Administrator`, or the policy you pass as `authorizationPolicy`, and applies the origin check in cookie mode.

| Endpoint | Description | Responses |
| --- | --- | --- |
| `POST admin/users` | Create a user. Body `{ "userInfo": { ... }, "password": "..." }`. | 200 `TUserDto`; 400 `InvalidUser` or Identity errors; 401; 403 |
| `DELETE admin/users/{userId}/two-factor` | Reset a user's two-factor. Mapped when `ITwoFactorManagementService` is registered. See [two-factor](two-factor.md). | see that document |
| `DELETE admin/users/{userId}/sessions` | End every session of a user. Mapped when `ISessionRevocationService` is registered. See [session revocation](account-status-and-session-revocation.md#endpoints). | see that document |

`PUT admin/users/{userId}/email` is mapped separately; see [email change](email-change.md).

Creating a user:

- The user name defaults to the email when the DTO does not carry one.
- The account is created with `EmailConfirmed = true`, because an administrator vouches for the address. The account therefore passes any confirmed-email requirement (see [verification](verification.md)).
- **No token or session is returned.** The administrator creates the account; the user signs in with the password you handed over, or resets it through [forgot password](forgot-password.md).

## Notes for frontend developers

- A change to a user's roles or claims ends that user's current **access tokens**. Their next call fails with 401; the client should refresh (refresh tokens are not revoked by a role or claim change) and the new token carries the new roles and claims. Whether the change takes effect immediately depends on `ISessionRevocationService` being registered; see [Security notes](#security-notes).
- Role-claim changes and role create, update and delete do **not** invalidate tokens. Users holding the role keep their old role and role-claim data until their access token expires, so a removed permission can keep working for up to one access token lifetime, and an added one appears only after the token is reissued. See [session revocation](account-status-and-session-revocation.md#session-revocation).
- `404` on a `{userId}` route means the user does not exist. Do not use it to probe for accounts from a public client; these endpoints are for administrative tools only.
- In cookie mode, send the `Origin` header on every `POST`, `PUT` and `DELETE`; a missing or untrusted origin returns 403 `forbidden_origin`. Browsers do this automatically for cross-origin and form requests; other HTTP clients must add it. See [cookie sessions](cookie-sessions.md).
- The role endpoints speak in role entities. Treat `normalizedName` and `concurrencyStamp` as server-owned: send what you received from a `GET` when you `PUT`.

## Configuration

This feature has no options class. Its behavior is controlled where you map it:

| Setting | Effect |
| --- | --- |
| `authorizationPolicy` of each `Map*` method | Named policy instead of the role `Administrator`. |
| `RequireAuthorization(...)` on a parent group | Applies **in addition** to the method's own rule. |
| `mapTwoFactorReset: false` | Leaves out the administrator two-factor reset. |
| `mapSessionRevocation: false` | Leaves out the administrator session endpoint. |
| Registering `ISessionRevocationService<TUser>` | Role and user-claim changes invalidate the target's access tokens. |
| Registering `IAuthenticationEventPublisher` sinks | Role and claim changes are recorded as events. |
| Registering the cookie session issuer | Turns on the origin check for all manage groups. |

`MapAdminUserApi` needs `IUserManager<TUser>` and a user mapper and throws at startup when either is missing.

## Extensibility

| Interface | Role | What replacing it changes |
| --- | --- | --- |
| `IUserManager<TUser>` | Find users by id or name; create users. | Lookups and creation in `MapUserGetApi` and `MapAdminUserApi`. |
| `IUserRoleManager<TUser>` | `AddToRoleAsync`, `AddToRolesAsync`, `RemoveFromRoleAsync`, `RemoveFromRolesAsync`, `GetRolesAsync`, `IsInRoleAsync`, `GetUsersInRoleAsync`. | Role assignment rules, for example validating role names or forbidding self-escalation. |
| `IUserClaimManager<TUser>` | Add, add many, replace, remove, remove many, get, and find users by claim. | User claim rules. |
| `IRoleManager<TRole>` | `Roles`, create, update, delete, find by id or name, `RoleExistsAsync`, role claims. | Role storage and rules. |
| `IUserMapper<TUser, TUserDto>` | Builds the DTO returned to callers. | What `GET` user and `POST admin/users` expose. |
| `ISessionRevocationService<TUser>` | Invalidates access tokens. | How role and claim changes reach active sessions. |
| `IAuthenticationEventPublisher` | Receives `RoleAssigned`, `RoleRemoved`, `ClaimAdded`, `ClaimRemoved`. | Audit. See [authentication events](authentication-events.md). |

All of them resolve to the same scoped instances as described in [identity integration](identity-integration.md) and [extensibility](extensibility.md). A custom `IUserRoleManager<TUser>` is the right place for rules such as "only a `SuperAdmin` may grant `Administrator`", because the endpoints add none of their own.

## Security notes

1. **Protected by default (changed from earlier builds).** All of these methods require the role `Administrator` unless you pass a policy name. Earlier builds mapped plain endpoints and relied on you to add `RequireAuthorization`; a group that did so with another role or policy now needs that policy passed to the method, because the group's authorization and the method's both apply. A group that had no authorization at all is now closed to everyone but administrators. Whatever you pass decides who can read every user and role and who can grant any role or claim, including to themselves, so keep it as narrow as the role it protects.
2. **Prefer a separate, narrow policy for manage groups.** Anyone who may assign roles or claims can give themselves `Administrator`. Treat the right to call a manage endpoint as equivalent to full administrator rights, and keep the policy as small as the role it protects.
3. **Roles and claims are authorization data.** If your policies read a claim such as `permission=users.write`, then `POST {userId}/claim` is an authorization-bypass tool for whoever can call it.
4. **Role-claim and role changes do not end sessions (documented limitation).** Only user role and user claim changes invalidate access tokens. After changing a role's claims, deleting a role, or updating a role, existing tokens keep the old authorization until they expire, so revoking a permission from a role is not immediate. Keep access token lifetimes short. For a change that must take effect at once, invalidate the affected users yourself with `InvalidateAccessTokensAsync`, or end their sessions with `DELETE admin/users/{userId}/sessions`. See [Account status and session revocation](account-status-and-session-revocation.md).
5. **Revocation is optional.** Without `ISessionRevocationService<TUser>`, role and user-claim changes apply to new tokens only. In cookie mode the stamp validation described in [cookie sessions](cookie-sessions.md) still applies only where you registered it.
6. **Role entities are exposed directly.** `GET` role and `POST`/`PUT /` use `TRole` itself. With a custom role type, every public property is both readable and writable through these endpoints (over-posting). Wrap the endpoints in your own DTO-based endpoints, or use only the claim and user-role endpoints, if your role type carries anything you do not want clients to set.
7. **Lookups reveal existence.** 200 versus 404 on user lookups tells the caller whether a user exists. That is acceptable for authorized staff, and a reason never to map these endpoints on a public group. The data returned is whatever your `IUserMapper` produces; review it so that it carries no secrets.
8. **Administrator-created accounts are confirmed.** `POST admin/users` sets `EmailConfirmed = true` without verifying the address, and returns no token. The password you set is a credential: use a strong one, hand it over through a secure channel, or let the user set it through [forgot password](forgot-password.md).
9. **Cookie mode.** All manage groups check the request origin, but `Get` groups are plain GETs and rely on your authorization. Use `RequireTrustedOrigin()` yourself on any additional state-changing endpoint you build next to these.
10. **Audit.** Register an event sink. Role and claim changes record who changed what (the claim value is never recorded).

## Related

- [Identity integration](identity-integration.md): the managers behind these endpoints.
- [Account status and session revocation](account-status-and-session-revocation.md): how role and claim changes reach active sessions.
- [Two-factor](two-factor.md): the administrator reset.
- [Email change](email-change.md): the administrator email endpoint.
- [Authentication events](authentication-events.md): role and claim events.
- [Security](security.md): origin check and deployment guidance.
- [API conventions](api-conventions.md): status codes and the error shape.
- [Extensibility](extensibility.md): replacing services.
