using Microsoft.AspNetCore.Http;

namespace RuntimeApps.Authentication.Shared.Security {
    /// <summary>
    /// Cookie attribute rules shared by every cookie the library issues or validates. Browsers apply the name prefixes
    /// case-insensitively, so the prefix checks here do too.
    /// </summary>
    internal static class CookiePolicyRules {
        internal const string HostPrefix = "__Host-";
        internal const string SecurePrefix = "__Secure-";

        private const string Separators = "()<>@,;:\\\"/[]?={}";

        /// <summary>
        /// Returns one message for every rule the cookie breaks. Whether the cookie is Secure at all is the caller's rule,
        /// because each cookie exposes that setting differently; this method only checks what depends on it.
        /// </summary>
        internal static IEnumerable<string> Check(string name,
                                                  bool secure,
                                                  string path,
                                                  string domain,
                                                  SameSiteMode sameSite,
                                                  bool httpOnly) {
            if(string.IsNullOrWhiteSpace(name)) {
                yield return "The cookie name is required.";
                yield break;
            }

            if(!IsToken(name))
                yield return $"The cookie name '{name}' contains characters that are not allowed in a cookie name (whitespace, control characters or any of {Separators}).";

            if(name.StartsWith(HostPrefix, StringComparison.OrdinalIgnoreCase)) {
                if(!secure)
                    yield return "A __Host- cookie must be Secure.";
                if(!string.Equals(path, "/", StringComparison.Ordinal))
                    yield return "A __Host- cookie requires the path to be set to '/'.";
                if(!string.IsNullOrEmpty(domain))
                    yield return "A __Host- cookie must not set a Domain.";
            }
            else if(name.StartsWith(SecurePrefix, StringComparison.OrdinalIgnoreCase) && !secure) {
                yield return "A __Secure- cookie must be Secure.";
            }

            if(sameSite == SameSiteMode.Unspecified)
                yield return "SameSite must be Strict, Lax or None; an unspecified value leaves the choice to each browser.";
            else if(sameSite == SameSiteMode.None && !secure)
                yield return "SameSite=None requires a Secure cookie.";

            if(!httpOnly)
                yield return "The cookie must be HttpOnly.";
        }

        private static bool IsToken(string name) {
            foreach(var c in name) {
                if(c <= ' ' || c >= '\u007f' || Separators.IndexOf(c) >= 0)
                    return false;
            }
            return true;
        }
    }
}
