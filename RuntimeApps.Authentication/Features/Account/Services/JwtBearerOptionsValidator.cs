using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace RuntimeApps.Authentication.Features.Account.Services {
    /// <summary>
    /// Startup validation of the JWT settings of one scheme registered through <c>UseJwt</c>. It collects every problem so a
    /// misconfigured application reports all of them at once. Token validation is never switched off silently: a setting that
    /// weakens validation is an error, in every environment.
    /// </summary>
    internal sealed class JwtBearerOptionsValidator: IValidateOptions<JwtBearerOptions> {
        /// <summary>Access tokens living longer than this are allowed, but logged as a warning.</summary>
        internal static readonly TimeSpan LongLifetimeWarningThreshold = TimeSpan.FromHours(1);

        internal static readonly TimeSpan MaximumClockSkew = TimeSpan.FromMinutes(5);

        private readonly string _scheme;
        private readonly ILogger _logger;

        public JwtBearerOptionsValidator(string scheme, ILoggerFactory loggerFactory) {
            _scheme = scheme;
            _logger = loggerFactory?.CreateLogger<JwtBearerOptionsValidator>();
        }

        public ValidateOptionsResult Validate(string name, JwtBearerOptions options) {
            // Other JwtBearer schemes of the application are not ours to judge.
            if(!string.Equals(name, _scheme, StringComparison.Ordinal))
                return ValidateOptionsResult.Skip;

            var failures = new List<string>();
            void Add(string message) => failures.Add($"JWT scheme '{_scheme}': {message}");

            var parameters = options.TokenValidationParameters;
            if(parameters == null) {
                Add("TokenValidationParameters must be set.");
                return ValidateOptionsResult.Fail(failures);
            }

            var activeKey = parameters.IssuerSigningKey;
            if(activeKey == null)
                Add("IssuerSigningKey must be set. It is the active key that signs issued tokens.");

            var keys = JwtSigningAlgorithms.AllKeys(parameters);
            foreach(var key in keys) {
                var family = JwtSigningAlgorithms.FamilyOf(key);
                var label = string.IsNullOrEmpty(key.KeyId) ? key.GetType().Name : $"{key.GetType().Name} '{key.KeyId}'";
                if(JwtSigningAlgorithms.Infer(key) == null) {
                    Add($"{label} is not a supported signing key. Use a symmetric key, an RSA key, or an ECDSA key on curve P-256, P-384 or P-521.");
                    continue;
                }
                if(family == JwtKeyFamily.Symmetric && key.KeySize < JwtSigningAlgorithms.MinimumSymmetricKeyBits)
                    Add($"{label} has {key.KeySize} bits. Symmetric signing keys need at least {JwtSigningAlgorithms.MinimumSymmetricKeyBits} bits (32 bytes).");
                if(family == JwtKeyFamily.Rsa && key.KeySize < JwtSigningAlgorithms.MinimumRsaKeyBits)
                    Add($"{label} has {key.KeySize} bits. RSA signing keys need at least {JwtSigningAlgorithms.MinimumRsaKeyBits} bits.");
            }

            var hasSymmetric = keys.Any(key => JwtSigningAlgorithms.FamilyOf(key) == JwtKeyFamily.Symmetric);
            var hasAsymmetric = keys.Any(key => JwtSigningAlgorithms.FamilyOf(key) is JwtKeyFamily.Rsa or JwtKeyFamily.EllipticCurve);
            if(hasSymmetric && hasAsymmetric)
                Add("Symmetric and asymmetric keys must not be mixed in IssuerSigningKey and IssuerSigningKeys.");

            var algorithms = parameters.ValidAlgorithms?.ToList() ?? new List<string>();
            foreach(var algorithm in algorithms) {
                if(string.Equals(algorithm, "none", StringComparison.OrdinalIgnoreCase))
                    Add("ValidAlgorithms must not contain 'none'.");
                else if(!keys.Any(key => JwtSigningAlgorithms.IsCompatible(algorithm, key)))
                    Add($"ValidAlgorithms contains '{algorithm}', which none of the configured signing keys can verify.");
            }
            if(activeKey != null && JwtSigningAlgorithms.Infer(activeKey) != null
                && !algorithms.Any(algorithm => JwtSigningAlgorithms.IsCompatible(algorithm, activeKey))) {
                Add("ValidAlgorithms must contain an algorithm that the active signing key supports.");
            }

            void Require(bool value, string setting) {
                if(!value)
                    Add($"{setting} must be true. Turning off token validation is not supported.");
            }
            Require(parameters.ValidateIssuerSigningKey, nameof(parameters.ValidateIssuerSigningKey));
            Require(parameters.ValidateIssuer, nameof(parameters.ValidateIssuer));
            Require(parameters.ValidateAudience, nameof(parameters.ValidateAudience));
            Require(parameters.ValidateLifetime, nameof(parameters.ValidateLifetime));
            Require(parameters.RequireSignedTokens, nameof(parameters.RequireSignedTokens));
            Require(parameters.RequireExpirationTime, nameof(parameters.RequireExpirationTime));

            if(string.IsNullOrWhiteSpace(parameters.ValidIssuer))
                Add("ValidIssuer must be set. It is written into issued tokens and checked on every request.");
            if(string.IsNullOrWhiteSpace(parameters.ValidAudience))
                Add("ValidAudience must be set. It is written into issued tokens and checked on every request.");

            if(parameters.ClockSkew < TimeSpan.Zero || parameters.ClockSkew > MaximumClockSkew)
                Add($"ClockSkew must be between zero and {MaximumClockSkew.TotalMinutes:0} minutes.");

            // With more than one key, tokens must say which key signed them and every key must be addressable.
            if(parameters.IssuerSigningKeys != null && parameters.IssuerSigningKeys.Any(key => key != null)) {
                var keyIds = new HashSet<string>(StringComparer.Ordinal);
                foreach(var key in keys) {
                    if(string.IsNullOrEmpty(key.KeyId))
                        Add($"Every key needs a KeyId when IssuerSigningKeys is used; a {key.GetType().Name} has none.");
                    else if(!keyIds.Add(key.KeyId))
                        Add($"KeyId '{key.KeyId}' is used by more than one key. Key ids must be unique.");
                }
            }

            // RefreshInterval is also the lifetime of issued access tokens.
            if(options.RefreshInterval <= TimeSpan.Zero) {
                Add("RefreshInterval is the lifetime of issued access tokens and must be greater than zero.");
            }
            else if(options.RefreshInterval > LongLifetimeWarningThreshold) {
                _logger?.LogWarning(
                    "JWT scheme '{Scheme}': RefreshInterval is {Lifetime}, so issued access tokens stay valid that long. A stateless access token cannot be revoked before it expires; prefer a short RefreshInterval together with refresh tokens.",
                    _scheme, options.RefreshInterval);
            }

            return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
        }
    }
}
