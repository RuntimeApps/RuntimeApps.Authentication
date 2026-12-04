# Cookie Authentication Sample

This sample demonstrates cookie authentication with optional refresh-token management.

The sample enables refresh tokens explicitly with `AddRefreshToken()` and registers the EF store with SQL Server. Its DbContext includes the refresh-token entity configuration. Run the EF Core migration for the sample database before using the refresh endpoints.

```cs
.AddEfRefreshTokenStore<ApplicationDbContext, IdentityUser<int>, IdentityRole<int>, int>()
.AddRefreshToken(options => {
    options.TokenLifetime = TimeSpan.FromDays(30);
    options.AbsoluteSessionLifetime = TimeSpan.FromDays(90);
    options.CleanupRetention = TimeSpan.FromDays(30);
    options.RevokeFamilyOnReuse = true;
})
```

A session ends at `AbsoluteSessionLifetime` after login no matter how often it is refreshed. `RefreshTokenCleanupWorker` shows how an application schedules `IRefreshTokenCleanupService<int>`; the library does not run cleanup on its own. The `AddRefreshTokenSessionHardening` migration adds the `AbsoluteExpiresAt` column and the `RevokedAt` index to a database that already has the refresh-token table.

Map sessions explicitly with `app.MapGroup("api/session").MapSessionApi<IdentityUser<int>, int>()` after registering refresh-token support. Refresh and current-session logout use refresh-token credentials; logout-all requires an authenticated user. Cookie refresh credentials are stored in a Secure, HttpOnly cookie. Every state-changing request must carry a trusted `Origin` header; see the next section.

Each successful login creates an independent session. Refresh-token reuse revokes only the affected session family; logout-all revokes all sessions for the authenticated user.

Applications that do not call `AddRefreshToken()` retain the existing cookie authentication behavior and do not need the refresh-token entity.

## Cookie hardening and CSRF

`AddCookieSession` in `Program.cs` registers the session cookie and the issuer in one call. The cookie is named `__Host-runtimeapps-session` and is Secure, HttpOnly, `Path=/`, host-only and `SameSite=Lax`. Name, SameSite, lifetime and sliding expiration can be changed in the same callback. The library validates the result on startup and refuses to start if the cookie is weaker than allowed.

In cookie mode the library checks the `Origin` header of login, account, admin and session requests that change state. The sample's own origin is always trusted, so a front end served by the sample needs no configuration. A single-page application on another origin is added in `appsettings.json`:

```json
"Authentication": { "Cookie": { "TrustedOrigins": [ "https://app.example.com" ] } }
```

If that application is on a different origin, you also need a credentialed CORS policy for the exact origin, but CORS does not replace `TrustedOrigins`. See "Cookie sessions, CSRF and CORS" in the repository README for same-site and cross-site setups and for the optional antiforgery layer.
