# Customize jwt claim

Asp.Net identity handels claim of generated token. It adds needed claims with standard types. There is two implementation of token claim generator in ASP.Net identity. 

* **UserClaimsPrincipalFactory<TUser>**: This class generated basic user claims. The list of claims are:

    * **UserId**

    * **UserName**

    * **Email**: if UserStore implementes `IUserEmailStore` and user has email.

    * **SecurityStamp**: if UserStore implementes ``IUserSecurityStampStore`.

    * **UserClaim**: if UserStore implementes `IUserClaimStore` and user has custom claim.

* **UserClaimsPrincipalFactory<TUser, TRole>** : This class inharient `UserClaimsPrincipalFactory<TUser>` and generate role claims:

    * **Role**: if UserStore implements `IUserRoleStore` and user has roles.

    * **RoleClaim**: RoleStore implemets `IRoleClaimStore` and roles have claims.

If you want more claims or some claims should be changed you shoul implement `IUserClaimsPrincipalFactory` or inharent one of implementations and add you custom claims. Finaly you should add your implementation to DI for this interface implementation.

This example shows how to add mobile phone to claims. The generated token has all of default claims and MobilePhone claim.

One of usage of this approach is that you can add user age to claims and make Authorize base on user ages.

## JWT signing key

The sample does not contain a signing key. Before running it, set one (a long random value, 32 or more characters) in user secrets, from this sample's folder, or in an environment variable:

```sh
dotnet user-secrets set "Jwt:Key" "<a long random value>"
```

The environment variable form is `Jwt__Key`. User secrets are read when the environment is `Development`. The application stops at startup with a clear message if the key is missing or too short. Signature, issuer, audience and lifetime of every token are always validated.
