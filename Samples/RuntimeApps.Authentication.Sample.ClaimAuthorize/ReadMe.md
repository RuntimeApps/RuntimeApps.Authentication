# Claim Authorization Sample

This sample shows how to manage roles, role claims, user roles and user claims. In this sample `UserManager` claim has been defined to users want to have access user manager parts. `UserManager` claim type has 5 deferent value which is shown as a number. There is the list of claim values that has been defined for `UserManager` claim type:

```cs
public static ClaimData UserManagerClaim { get; } = new ClaimData("UserManager", "Claims of users access to managing users", new Dictionary<string, string>() {
                { "1", "View users info" },
                { "2", "Manage users data" },
                { "3", "Manage users roles" },
                { "4", "Manage role infos" },
                { "5", "Manage role claims" },
            });
```

In this sample each claim value has all permisions before there number. For example, if a user has `UserManager` claim with value of 3, user can view, manage users and user roles but he cannot manage roles and role claims. These defenition has been defined in [PolicyConsts](./PolicyConsts.cs) class. You can use your own palicy and claim defenition based in your need.

In Asp.Net core identity users can have claims as same as roles. So each user has sum of own claims and role claims which will be added to created jwt token. 

```cs

app.MapGroup("api")
    .WithTags("Authentication APIs")
    .MapAuthenticationApi<IdentityUser<int>, IdentityUserDto<int>, int>();

app.MapGroup("api/account")
    .WithTags("Account APIs")
    .MapAccountManagementApi<IdentityUser<int>, IdentityUserDto<int>, int>();

app.MapGroup("api/user")
    .WithTags("User View")
    .MapUserGetApi<IdentityUser<int>, IdentityUserDto<int>>(PolicyConsts.ViewUserPolicy);

app.MapGroup("api/user")
    .WithTags("User Manage")
    .MapUserClaimGetApi<IdentityUser<int>>(PolicyConsts.ManageUserRolePolicy)
    .MapUserClaimManageApi<IdentityUser<int>>(PolicyConsts.ManageUserRolePolicy)
    .MapUserRoleGetApi<IdentityUser<int>>(PolicyConsts.ManageUserRolePolicy)
    .MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>(PolicyConsts.ManageUserRolePolicy);

app.MapGroup("api/role")
    .WithTags("Role Claim")
    .MapRoleClaimGetApi<IdentityRole<int>>(PolicyConsts.ManageRoleClaimPolicy)
    .MapRoleClaimManageApi<IdentityRole<int>>(PolicyConsts.ManageRoleClaimPolicy);

app.MapGroup("api/role")
    .WithTags("Role")
    .MapRoleGetApi<IdentityRole<int>>(PolicyConsts.ManageRolePolicy)
    .MapRoleManageApi<IdentityRole<int>>(PolicyConsts.ManageRolePolicy);

app.MapGet("api/claim", () => ClaimConsts.GetAllClaimData());

```

## JWT signing key

The sample does not contain a signing key. Before running it, set one (a long random value, 32 or more characters) in user secrets, from this sample's folder, or in an environment variable:

```sh
dotnet user-secrets set "Jwt:Key" "<a long random value>"
```

The environment variable form is `Jwt__Key`. User secrets are read when the environment is `Development`. The application stops at startup with a clear message if the key is missing or too short. Signature, issuer, audience and lifetime of every token are always validated.
