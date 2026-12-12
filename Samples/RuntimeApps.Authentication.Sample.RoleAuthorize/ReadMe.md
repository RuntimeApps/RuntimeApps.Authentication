# Role Aithorization Sample

This sample shows how to manage user roles and add role authorization to the system. Three roles has been defined with the name of `UserManager`, `UserViewer` and `OtherRole`. In this sample only the users that have `UserManager` role can create users. Also, `UserViewer` can view user info while `OtherRole` do not have any access to user controller. 

ASP.Net core has deferent ways to manage authorization and one of them is [Role-based authorization](https://learn.microsoft.com/en-us/aspnet/core/security/authorization/roles). Also, ASP.Net core identity handels role managements, so all roles will be added to the token and you only need to register authorization policies that require those roles. The user and role endpoints are protected by the `Administrator` role unless you pass them the name of a policy, so this sample registers a `ViewUsers` and a `ManageUsers` policy and passes them to the endpoints.

```cs
builder.Services.AddAuthorization(options => {
    options.AddPolicy(RoleConsts.ViewUsersPolicy, policy => policy.RequireRole(RoleConsts.UserViewRole, RoleConsts.UserManagerRole));
    options.AddPolicy(RoleConsts.ManageUsersPolicy, policy => policy.RequireRole(RoleConsts.UserManagerRole));
});
```

```cs

app.MapGroup("api")
    .WithTags("Authentication APIs")
    .MapAuthenticationApi<IdentityUser<int>, IdentityUserDto<int>, int>();

app.MapGroup("api/account")
    .WithTags("Account APIs")
    .MapAccountManagementApi<IdentityUser<int>, IdentityUserDto<int>, int>();

app.MapGroup("api/user")
    .WithTags("User View")
    .MapUserGetApi<IdentityUser<int>, IdentityUserDto<int>>(RoleConsts.ViewUsersPolicy);

app.MapGroup("api/role")
    .WithTags("Role View")
    .MapRoleGetApi<IdentityRole<int>>(RoleConsts.ViewUsersPolicy);

app.MapGroup("api/user")
    .WithTags("User Manage")
    .MapUserRoleGetApi<IdentityUser<int>>(RoleConsts.ManageUsersPolicy)
    .MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>(RoleConsts.ManageUsersPolicy);

```

## JWT signing key

The sample does not contain a signing key. Before running it, set one (a long random value, 32 or more characters) in user secrets, from this sample's folder, or in an environment variable:

```sh
dotnet user-secrets set "Jwt:Key" "<a long random value>"
```

The environment variable form is `Jwt__Key`. User secrets are read when the environment is `Development`. The application stops at startup with a clear message if the key is missing or too short. Signature, issuer, audience and lifetime of every token are always validated.
