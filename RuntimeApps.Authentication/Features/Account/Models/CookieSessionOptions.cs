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
    }
}
