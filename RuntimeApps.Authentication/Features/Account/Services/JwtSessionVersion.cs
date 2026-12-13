using Microsoft.IdentityModel.Tokens;
using System.Security.Cryptography;
using System.Text;

namespace RuntimeApps.Authentication.Features.Account.Services {
    /// <summary>
    /// The session version written into an access token: a one-way, domain-separated hash of the security stamp. The stamp is
    /// key material for Identity's email and phone codes, so it must never appear in a token; the hash identifies a stamp
    /// without revealing it.
    /// </summary>
    internal static class JwtSessionVersion {
        /// <summary>The domain used when the application does not set one.</summary>
        public const string DefaultDomain = "runtimeapps.session-version.v1:";

        /// <param name="securityStamp">The user's current security stamp.</param>
        /// <param name="domain">Separates the versions of applications that share users. Null or empty means <see cref="DefaultDomain"/>.</param>
        public static string Compute(string securityStamp, string domain = null) {
            ArgumentException.ThrowIfNullOrEmpty(securityStamp);
            return Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(Resolve(domain) + securityStamp)));
        }

        private static string Resolve(string domain) => string.IsNullOrEmpty(domain) ? DefaultDomain : domain;

        /// <summary>Compares in fixed time, so the check does not reveal how much of a guessed value was right.</summary>
        public static bool Matches(string claimValue, string securityStamp, string domain = null) =>
            !string.IsNullOrEmpty(claimValue) && !string.IsNullOrEmpty(securityStamp)
            && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(claimValue), Encoding.UTF8.GetBytes(Compute(securityStamp, domain)));
    }
}
