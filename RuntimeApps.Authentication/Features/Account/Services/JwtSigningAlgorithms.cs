using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using System.Security.Cryptography.X509Certificates;

namespace RuntimeApps.Authentication.Features.Account.Services {
    internal enum JwtKeyFamily {
        Unsupported = 0,
        Symmetric = 1,
        Rsa = 2,
        EllipticCurve = 3
    }

    /// <summary>
    /// Single place that decides which JWT signing algorithm belongs to which key. The signing code, the allowlist and the
    /// startup validator all use it, so they cannot disagree about what a key may sign.
    /// </summary>
    internal static class JwtSigningAlgorithms {
        internal const int MinimumSymmetricKeyBits = 256;
        internal const int MinimumRsaKeyBits = 2048;

        public static JwtKeyFamily FamilyOf(SecurityKey key) {
            switch(key) {
                case SymmetricSecurityKey:
                    return JwtKeyFamily.Symmetric;
                case RsaSecurityKey:
                    return JwtKeyFamily.Rsa;
                case ECDsaSecurityKey:
                    return JwtKeyFamily.EllipticCurve;
                case X509SecurityKey x509:
                    return FamilyOf(x509);
                case JsonWebKey jsonWebKey:
                    return jsonWebKey.Kty switch {
                        "oct" => JwtKeyFamily.Symmetric,
                        "RSA" => JwtKeyFamily.Rsa,
                        "EC" => JwtKeyFamily.EllipticCurve,
                        _ => JwtKeyFamily.Unsupported
                    };
                default:
                    return JwtKeyFamily.Unsupported;
            }
        }

        /// <summary>The algorithm a key signs with when the application does not choose one, or null for an unsupported key.</summary>
        public static string Infer(SecurityKey key) {
            if(key == null)
                return null;
            return FamilyOf(key) switch {
                JwtKeyFamily.Symmetric => SecurityAlgorithms.HmacSha256,
                JwtKeyFamily.Rsa => SecurityAlgorithms.RsaSha256,
                JwtKeyFamily.EllipticCurve => key.KeySize switch {
                    256 => SecurityAlgorithms.EcdsaSha256,
                    384 => SecurityAlgorithms.EcdsaSha384,
                    521 => SecurityAlgorithms.EcdsaSha512,
                    _ => null
                },
                _ => null
            };
        }

        /// <summary>Whether <paramref name="algorithm"/> is an algorithm this key can sign and verify.</summary>
        public static bool IsCompatible(string algorithm, SecurityKey key) {
            if(string.IsNullOrEmpty(algorithm) || key == null)
                return false;
            return FamilyOf(key) switch {
                JwtKeyFamily.Symmetric => algorithm is SecurityAlgorithms.HmacSha256 or SecurityAlgorithms.HmacSha384 or SecurityAlgorithms.HmacSha512,
                JwtKeyFamily.Rsa => algorithm is SecurityAlgorithms.RsaSha256 or SecurityAlgorithms.RsaSha384 or SecurityAlgorithms.RsaSha512
                    or SecurityAlgorithms.RsaSsaPssSha256 or SecurityAlgorithms.RsaSsaPssSha384 or SecurityAlgorithms.RsaSsaPssSha512,
                JwtKeyFamily.EllipticCurve => string.Equals(algorithm, Infer(key), StringComparison.Ordinal),
                _ => false
            };
        }

        /// <summary>The active signing key first, then the validation-only keys, without duplicates.</summary>
        public static IReadOnlyList<SecurityKey> AllKeys(TokenValidationParameters parameters) {
            var keys = new List<SecurityKey>();
            if(parameters.IssuerSigningKey != null)
                keys.Add(parameters.IssuerSigningKey);
            if(parameters.IssuerSigningKeys != null) {
                foreach(var key in parameters.IssuerSigningKeys) {
                    if(key != null && !keys.Any(existing => ReferenceEquals(existing, key)))
                        keys.Add(key);
                }
            }
            return keys;
        }

        /// <summary>
        /// The algorithm used to sign new tokens: the first entry of <c>ValidAlgorithms</c> that the active key supports,
        /// otherwise the algorithm inferred from the key type.
        /// </summary>
        public static string SelectSigningAlgorithm(TokenValidationParameters parameters) {
            var key = parameters?.IssuerSigningKey;
            if(key == null)
                return null;
            if(parameters.ValidAlgorithms != null) {
                foreach(var algorithm in parameters.ValidAlgorithms) {
                    if(IsCompatible(algorithm, key))
                        return algorithm;
                }
            }
            return Infer(key);
        }

        /// <summary>
        /// Post-configure step: when the application did not list accepted algorithms, accept exactly the ones the configured
        /// keys imply. An application-supplied list is left alone and checked by the validator.
        /// </summary>
        public static void PopulateAllowedAlgorithms(JwtBearerOptions options) {
            var parameters = options.TokenValidationParameters;
            if(parameters == null)
                return;
            if(parameters.ValidAlgorithms != null && parameters.ValidAlgorithms.Any())
                return;
            var algorithms = AllKeys(parameters).Select(key => Infer(key)).Where(algorithm => algorithm != null)
                .Distinct(StringComparer.Ordinal).ToList();
            if(algorithms.Count > 0)
                parameters.ValidAlgorithms = algorithms;
        }

        private static JwtKeyFamily FamilyOf(X509SecurityKey key) {
            var certificate = key.Certificate;
            if(certificate == null)
                return JwtKeyFamily.Unsupported;
            using var rsa = certificate.GetRSAPublicKey();
            if(rsa != null)
                return JwtKeyFamily.Rsa;
            using var ecdsa = certificate.GetECDsaPublicKey();
            if(ecdsa != null)
                return JwtKeyFamily.EllipticCurve;
            return JwtKeyFamily.Unsupported;
        }
    }
}
