using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace RuntimeApps.Authentication.Features.Account.Services;

/// <summary>
/// The session version written into an access token: a one-way, domain-separated hash of the security stamp. The stamp is
/// key material for Identity's email and phone codes, so it must never appear in a token; the hash identifies a stamp
/// without revealing it.
/// </summary>
internal static class JwtSessionVersion {
    private const string Domain = "runtimeapps.session-version.v1:";

    public static string Compute(string securityStamp) {
        ArgumentException.ThrowIfNullOrEmpty(securityStamp);
        return Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(Domain + securityStamp)));
    }

    /// <summary>Compares in fixed time, so the check does not reveal how much of a guessed value was right.</summary>
    public static bool Matches(string claimValue, string securityStamp) =>
        !string.IsNullOrEmpty(claimValue) && !string.IsNullOrEmpty(securityStamp)
        && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(claimValue), Encoding.UTF8.GetBytes(Compute(securityStamp)));
}
