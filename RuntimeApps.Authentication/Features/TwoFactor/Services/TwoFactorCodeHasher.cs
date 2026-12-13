using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using System.Security.Cryptography;
using System.Text;

namespace RuntimeApps.Authentication.Features.TwoFactor.Services {
    /// <summary>
    /// Default <see cref="ITwoFactorCodeHasher"/>: SHA-256 (upper-case hex, 64 characters) over the user key, method and
    /// code. The user key is length-prefixed so different combinations cannot produce the same input.
    /// </summary>
    public class TwoFactorCodeHasher: ITwoFactorCodeHasher {
        public virtual string Compute(string userKey, string method, string code) {
            ArgumentException.ThrowIfNullOrEmpty(userKey);
            ArgumentException.ThrowIfNullOrEmpty(method);
            ArgumentException.ThrowIfNullOrEmpty(code);
            var input = $"{userKey.Length}:{userKey}|{method}|{code}";
            return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(input)));
        }
    }
}
