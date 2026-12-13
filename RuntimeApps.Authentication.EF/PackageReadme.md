# RuntimeApps.Authentication.EF

Entity Framework Core stores for [`RuntimeApps.Authentication`](https://www.nuget.org/packages/RuntimeApps.Authentication/): the ASP.NET Core Identity stores, and the entities and stores for refresh tokens, verification requests and two-factor challenges.

Targets `net10.0` and `net11.0`.

```
dotnet add package RuntimeApps.Authentication.EF
```

You own the database migrations. Add the entities for the features you enable to your `DbContext` and create a migration.

## Documentation

- [Entity Framework Core setup](https://github.com/RuntimeApps/RuntimeApps.Authentication/blob/main/docs/entity-framework.md)
- [Quick start](https://github.com/RuntimeApps/RuntimeApps.Authentication/blob/main/ReadMe.md#quick-start)
- [Upgrading from 2.x](https://github.com/RuntimeApps/RuntimeApps.Authentication/blob/main/docs/upgrading.md)
- [Changelog](https://github.com/RuntimeApps/RuntimeApps.Authentication/blob/main/CHANGELOG.md)
