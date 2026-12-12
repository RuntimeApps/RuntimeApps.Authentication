# Custom identity user model sample
This sample costomize user and role model in ASP.Net core identity application. The only thing is that the user models should inhareant base models. There is the list of base models that could be used:

Model | Base Class | Description
--- | --- | ---
User | IdentityUser | This model has user information. Basic user information like `UserName`, `Email` and etc exist in base model and you could add more fileds to user model. Also you could map these fields from extrenal login by configuration of it.
UserDto | IdentityUserDto | This model introduce the fields that response in APIs. If you have some fields that have deferent name in `User` and `UserDto`, You should implement your own `IUserMapper<User, UserDto>` (see [UserMapper](./UserMapper.cs)) and register it with `AddUserMapper<UserDto, UserMapper>()`.
Role | IdentityRole | This model has role information. You could costomize it by your own.

## Custom model without inharent
if you want to use costom user model without inharent `IdentityUser`, you should implement all of user store interfaces. The needed implementation and sample are in [this sample](../RuntimeApps.Authentication.Sample.CustomStore/).

## JWT signing key

The sample does not contain a signing key. Before running it, set one (a long random value, 32 or more characters) in user secrets, from this sample's folder, or in an environment variable:

```sh
dotnet user-secrets set "Jwt:Key" "<a long random value>"
```

The environment variable form is `Jwt__Key`. User secrets are read when the environment is `Development`. The application stops at startup with a clear message if the key is missing or too short. Signature, issuer, audience and lifetime of every token are always validated.
