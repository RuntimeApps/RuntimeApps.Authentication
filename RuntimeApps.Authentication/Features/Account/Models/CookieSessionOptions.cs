namespace RuntimeApps.Authentication.Features.Account.Models {
    public sealed class CookieSessionOptions {
        public bool IsPersistent { get; set; }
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
