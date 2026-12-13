# RuntimeApps.Authentication

Authentication and account management for ASP.NET Core Web APIs, built on ASP.NET Core Identity. It is made for APIs with a separate frontend, such as a single-page app or a mobile app. Every feature is opt-in: you register and map only what your application uses.

- Minimal API endpoints for login, registration with email verification, password recovery and email change
- JWT or cookie sessions, with optional rotating refresh tokens
- Google, Facebook and Microsoft login from a provider token
- Two-factor authentication
- Rate limiting, session revocation and authentication events

Targets `net10.0` and `net11.0`. For the Entity Framework Core stores, add [`RuntimeApps.Authentication.EF`](https://www.nuget.org/packages/RuntimeApps.Authentication.EF/).

```
dotnet add package RuntimeApps.Authentication
```

## Documentation

- [Quick start](https://github.com/RuntimeApps/RuntimeApps.Authentication/blob/main/ReadMe.md#quick-start)
- [Feature documentation](https://github.com/RuntimeApps/RuntimeApps.Authentication/blob/main/docs/README.md)
- [Upgrading from 2.x](https://github.com/RuntimeApps/RuntimeApps.Authentication/blob/main/docs/upgrading.md)
- [Changelog](https://github.com/RuntimeApps/RuntimeApps.Authentication/blob/main/CHANGELOG.md)
- [Security policy](https://github.com/RuntimeApps/RuntimeApps.Authentication/blob/main/SECURITY.md)
