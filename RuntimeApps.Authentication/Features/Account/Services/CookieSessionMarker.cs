namespace RuntimeApps.Authentication.Features.Account.Services {
    /// <summary>
    /// Registered when the application chooses the cookie session issuer, so endpoint mapping can tell that sessions ride on
    /// cookies without resolving a scoped issuer.
    /// </summary>
    internal sealed class CookieSessionMarker {
    }

    /// <summary>Registered by <c>AddCookieSession</c>, so a second call fails with a clear message instead of a duplicate-scheme error.</summary>
    internal sealed class CookieSessionSchemeMarker {
    }
}
