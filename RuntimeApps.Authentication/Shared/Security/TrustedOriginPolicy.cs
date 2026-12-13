using Microsoft.AspNetCore.Http;

namespace RuntimeApps.Authentication.Shared.Security {
    /// <summary>
    /// Decides whether a state-changing, cookie-authenticated request comes from an origin the application trusts. The browser
    /// sets the <c>Origin</c> header itself and a page cannot change it, which is what makes the check meaningful. CORS settings
    /// are never consulted: CORS controls what a page may read, not whether the server acts on a request.
    /// </summary>
    internal static class TrustedOriginPolicy {
        /// <summary>
        /// Turns an origin into its canonical form (lower-case scheme and host, default port dropped) so that
        /// <c>https://App.example.com:443</c> and <c>https://app.example.com</c> compare equal. Returns false for anything that
        /// is not a plain http or https origin: no user info, no path other than "/", no query, no fragment.
        /// </summary>
        internal static bool TryNormalize(string origin, out string normalized) {
            normalized = null;
            if(!Uri.TryCreate(origin, UriKind.Absolute, out var uri))
                return false;
            if(uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
                return false;
            if(!string.IsNullOrEmpty(uri.UserInfo) || uri.AbsolutePath != "/" ||
               !string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment)) {
                return false;
            }

            normalized = uri.IsDefaultPort ? $"{uri.Scheme}://{uri.Host}" : $"{uri.Scheme}://{uri.Host}:{uri.Port}";
            return true;
        }

        /// <summary>
        /// True when the request carries exactly one <c>Origin</c> header that is the origin of the request itself or one of
        /// <paramref name="trustedOrigins"/>. A missing, repeated, malformed or <c>null</c> origin is never trusted.
        /// </summary>
        internal static bool IsTrusted(HttpRequest request, IEnumerable<string> trustedOrigins) {
            var header = request.Headers.Origin;
            if(header.Count != 1 || !TryNormalize(header[0], out var origin))
                return false;

            if(TryNormalize($"{request.Scheme}://{request.Host}", out var self) && string.Equals(origin, self, StringComparison.Ordinal))
                return true;

            if(trustedOrigins != null) {
                foreach(var trusted in trustedOrigins) {
                    if(TryNormalize(trusted, out var normalized) && string.Equals(origin, normalized, StringComparison.Ordinal))
                        return true;
                }
            }
            return false;
        }
    }
}
