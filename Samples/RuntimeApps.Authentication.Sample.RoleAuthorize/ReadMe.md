# Role Aithorization Sample

This sample shows how to manage user roles and add role authorization to the system. Three roles has been defined with the name of `UserManager`, `UserViewer` and `OtherRole`. In this sample only the users that have `UserManager` role can create users. Also, `UserViewer` can view user info while `OtherRole` do not have any access to user controller. 

ASP.Net core has deferent ways to manage authorization and one of them is [Role-based authorization](https://learn.microsoft.com/en-us/aspnet/core/security/authorization/roles). Also, ASP.Net core identity handels role managements, so all roles will be added to the token and you need only activate authorization by `builder.Services.AddAuthorization();`.

```cs

app.MapGroup("api")
    .WithTags("Authentication APIs")
    .MapAuthenticationApi<IdentityUser<int>, IdentityUserDto<int>, int>();

app.MapGroup("api/account")
    .WithTags("Account APIs")
    .MapAccountManagementApi<IdentityUser<int>, IdentityUserDto<int>, int>();

app.MapGroup("api/user")
    .WithTags("User View")
    .RequireAuthorization(config => config.RequireRole(RoleConsts.UserViewRole, RoleConsts.UserManagerRole))
    .MapUserGetApi<IdentityUser<int>, IdentityUserDto<int>>();

app.MapGroup("api/role")
    .WithTags("Role View")
    .RequireAuthorization(config => config.RequireRole(RoleConsts.UserViewRole, RoleConsts.UserManagerRole))
    .MapRoleGetApi<IdentityRole<int>>();

app.MapGroup("api/user")
    .WithTags("User Manage")
    .RequireAuthorization(config => config.RequireRole(RoleConsts.UserManagerRole))
    .MapUserRoleGetApi<IdentityUser<int>>()
    .MapUserRoleManageApi<IdentityUser<int>>(invalidateAccessTokens: true);

```

`invalidateAccessTokens: true` makes a role change take effect on the user's next request. Roles are copied into the JWT when it is issued, so without it a changed role only applies once the old token expires. The user's access token is rejected with 401 and a new sign-in (or a refresh, when refresh tokens are enabled) returns a token with the new roles. See [Account status, sessions and revocation](../../ReadMe.md#account-status-sessions-and-revocation).

## JWT signing key

The sample does not contain a signing key. Before running it, set one (a long random value, 32 or more characters) in user secrets, from this sample's folder, or in an environment variable:

```sh
dotnet user-secrets set "Jwt:Key" "<a long random value>"
```

The environment variable form is `Jwt__Key`. User secrets are read when the environment is `Development`. The application stops at startup with a clear message if the key is missing or too short. Signature, issuer, audience and lifetime of every token are always validated.
