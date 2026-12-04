namespace RuntimeApps.Authentication.Features.Account.Services;

/// <summary>
/// Registered when the application chooses the cookie session issuer, so endpoint mapping can tell that sessions ride on
/// cookies without resolving a scoped issuer.
/// </summary>
internal sealed class CookieSessionMarker {
}
