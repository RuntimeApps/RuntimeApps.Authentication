namespace RuntimeApps.Authentication.Features.Account.Models {
    public sealed class CookieSessionOptions {
        /// <summary>Whether the session cookie outlives the browser session. Defaults to <c>false</c>.</summary>
        public bool IsPersistent { get; set; }

        /// <summary>
        /// Name of the session cookie. The default <c>__Host-</c> prefix makes the browser accept the cookie only when it is
        /// Secure, has <c>Path=/</c> and carries no Domain. Used by <c>AddCookieSession</c>; ignored when the application
        /// registers the cookie scheme itself with <c>AddCookie</c>.
        /// </summary>
        public string CookieName { get; set; } = "__Host-runtimeapps-session";

        /// <summary>
        /// SameSite mode of the session cookie: <c>Lax</c> by default. <c>None</c> is needed only for cross-site clients.
        /// Used by <c>AddCookieSession</c>; ignored when the application registers the cookie scheme itself.
        /// </summary>
        public Microsoft.AspNetCore.Http.SameSiteMode SameSite { get; set; } = Microsoft.AspNetCore.Http.SameSiteMode.Lax;

        /// <summary>
        /// How long a session cookie ticket stays valid. Defaults to 8 hours. Used by <c>AddCookieSession</c>; ignored when the
        /// application registers the cookie scheme itself.
        /// </summary>
        public TimeSpan ExpireTimeSpan { get; set; } = TimeSpan.FromHours(8);

        /// <summary>
        /// Whether the ticket is renewed on activity. Defaults to <c>true</c>. Used by <c>AddCookieSession</c>; ignored when the
        /// application registers the cookie scheme itself.
        /// </summary>
        public bool SlidingExpiration { get; set; } = true;

        /// <summary>
        /// Whether the session cookie is checked against the user's security stamp and the account status policy while it is
        /// in use. Defaults to <c>true</c>. A session whose stamp changed (password change or reset, email change, logout of all
        /// sessions, administrative invalidation) or whose account is no longer allowed is rejected and its cookie removed.
        /// Setting <c>false</c> leaves the cookie valid until it expires, whatever happens to the account.
        /// Applies to <see cref="Scheme"/> whether it was registered by <c>AddCookieSession</c> or by the application's <c>AddCookie</c>.
        /// </summary>
        public bool ValidateSession { get; set; } = true;

        /// <summary>
        /// How often a session cookie is re-checked. When <c>null</c> (the default) ASP.NET Core Identity's own default of
        /// 30 minutes applies, so a revoked session can keep working for up to that long. A shorter interval closes that window
        /// at the price of one user lookup per interval per session; <see cref="TimeSpan.Zero"/> checks on every request.
        /// This sets Identity's <c>SecurityStampValidatorOptions.ValidationInterval</c>, which applies to every cookie scheme that
        /// uses Identity's security stamp validator. Must not be negative.
        /// </summary>
        public TimeSpan? ValidationInterval { get; set; }

        /// <summary>Name of the cookie authentication scheme that carries the session.</summary>
        public string Scheme { get; set; } = Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationDefaults.AuthenticationScheme;

        /// <summary>
        /// Exact origins, in addition to the application's own, that may send state-changing requests that rely on the session
        /// cookie, for example <c>https://app.example.com</c> when a single-page app on one host calls the API on another.
        /// Each entry is a scheme, a host and an optional port, with no path. This is a CSRF allowlist, not a CORS policy:
        /// configuring it does not make the browser let that origin read responses, and a CORS policy never adds to it.
        /// Empty by default, which trusts only the application's own origin.
        /// </summary>
        public IList<string> TrustedOrigins { get; set; } = new List<string>();

        /// <summary>
        /// Exact request paths for anonymous, state-changing APIs that the host application's trusted-origin middleware must
        /// protect even when no session cookie is present. This is useful for endpoints such as registration verification that
        /// establish a session, and password-recovery endpoints that perform sensitive actions. Paths start with <c>/</c> and
        /// must not include a query or fragment. The library does not install host middleware for these routes; the application
        /// must use this list when deciding which anonymous requests require a trusted <c>Origin</c>.
        /// </summary>
        public IList<string> TrustedUnauthorizedApis { get; set; } = new List<string>();
    }
}
