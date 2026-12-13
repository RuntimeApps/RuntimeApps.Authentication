using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using static RuntimeApps.Authentication.Test.JwtTestHarness;

namespace RuntimeApps.Authentication.Test {
    /// <summary>Production configuration fails fast: each weak or missing JWT setting stops the application at startup.</summary>
    public class JwtOptionsValidationTest {
        /// <summary>Applies <paramref name="configure"/> on top of a valid HMAC setup and expects startup validation to refuse it.</summary>
        private static void AssertRejected(Action<JwtBearerOptions> configure, string expectedMessage) {
            using var services = Build(options => {
                options.TokenValidationParameters.IssuerSigningKey = HmacKey("k1");
                configure(options);
            });

            var exception = Assert.Throws<OptionsValidationException>(() => OptionsOf(services));

            Assert.Contains(expectedMessage, string.Join(" | ", exception.Failures));
        }

        [Fact]
        public void ValidConfiguration_StartsWithoutWarnings() {
            var logs = new CapturingLoggerProvider();
            using var services = Build(options => options.TokenValidationParameters.IssuerSigningKey = HmacKey("k1"), logs);

            OptionsOf(services);

            Assert.DoesNotContain(logs.Entries, entry => entry.Level >= LogLevel.Warning && entry.Message.Contains("JWT scheme"));
        }

        [Fact]
        public void MissingSigningKey_FailsStartup() =>
            AssertRejected(options => options.TokenValidationParameters.IssuerSigningKey = null, "IssuerSigningKey must be set");

        [Fact]
        public void ShortSymmetricKey_FailsStartup() =>
            AssertRejected(options => options.TokenValidationParameters.IssuerSigningKey = HmacKey("k1", bytes: 16), "at least 256 bits");

        [Fact]
        public void ShortRsaKey_FailsStartup() =>
            AssertRejected(options => options.TokenValidationParameters.IssuerSigningKey = RsaKey("k1", bits: 1024), "at least 2048 bits");

        [Fact]
        public void MixingSymmetricAndAsymmetricKeys_FailsStartup() =>
            AssertRejected(options => options.TokenValidationParameters.IssuerSigningKeys = new SecurityKey[] { RsaKey("k2") }, "must not be mixed");

        [Fact]
        public void AlgorithmNone_FailsStartup() =>
            AssertRejected(options => options.TokenValidationParameters.ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256, "none" }, "must not contain 'none'");

        [Fact]
        public void AlgorithmNoKeyCanVerify_FailsStartup() =>
            AssertRejected(options => options.TokenValidationParameters.ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256, SecurityAlgorithms.RsaSha256 },
                "none of the configured signing keys can verify");

        [Fact]
        public void AlgorithmListWithoutAnAlgorithmOfTheActiveKey_FailsStartup() =>
            AssertRejected(options => {
                options.TokenValidationParameters.IssuerSigningKey = RsaKey("k1");
                options.TokenValidationParameters.ValidAlgorithms = new[] { SecurityAlgorithms.EcdsaSha256 };
            }, "none of the configured signing keys can verify");

        [Theory]
        [InlineData(nameof(TokenValidationParameters.ValidateIssuerSigningKey))]
        [InlineData(nameof(TokenValidationParameters.ValidateIssuer))]
        [InlineData(nameof(TokenValidationParameters.ValidateAudience))]
        [InlineData(nameof(TokenValidationParameters.ValidateLifetime))]
        [InlineData(nameof(TokenValidationParameters.RequireSignedTokens))]
        [InlineData(nameof(TokenValidationParameters.RequireExpirationTime))]
        public void DisabledValidation_FailsStartup(string setting) =>
            AssertRejected(options => typeof(TokenValidationParameters).GetProperty(setting).SetValue(options.TokenValidationParameters, false),
                setting + " must be true");

        [Fact]
        public void MissingIssuer_FailsStartup() =>
            AssertRejected(options => options.TokenValidationParameters.ValidIssuer = null, "ValidIssuer must be set");

        [Fact]
        public void MissingAudience_FailsStartup() =>
            AssertRejected(options => options.TokenValidationParameters.ValidAudience = " ", "ValidAudience must be set");

        [Fact]
        public void ClockSkewAboveTheLimit_FailsStartup() =>
            AssertRejected(options => options.TokenValidationParameters.ClockSkew = TimeSpan.FromMinutes(10), "ClockSkew must be between");

        [Fact]
        public void AccessTokenLifetimeOfZero_FailsStartup() =>
            AssertRejected(options => options.RefreshInterval = TimeSpan.Zero, "greater than zero");

        [Fact]
        public void RotationKeyWithoutKeyId_FailsStartup() =>
            AssertRejected(options => options.TokenValidationParameters.IssuerSigningKeys = new SecurityKey[] { HmacKey() }, "Every key needs a KeyId");

        [Fact]
        public void DuplicateKeyIds_FailStartup() =>
            AssertRejected(options => options.TokenValidationParameters.IssuerSigningKeys = new SecurityKey[] { HmacKey("k1") }, "more than one key");

        [Fact]
        public void SeveralProblems_AreReportedTogether() {
            using var services = Build(options => {
                options.TokenValidationParameters.IssuerSigningKey = HmacKey("k1", bytes: 8);
                options.TokenValidationParameters.ValidateAudience = false;
                options.TokenValidationParameters.ValidIssuer = null;
            });

            var exception = Assert.Throws<OptionsValidationException>(() => OptionsOf(services));

            Assert.Equal(3, exception.Failures.Count());
        }

        [Fact]
        public void LongAccessTokenLifetime_IsAllowed_ButWarns() {
            var logs = new CapturingLoggerProvider();
            using var services = Build(options => {
                options.TokenValidationParameters.IssuerSigningKey = HmacKey("k1");
                options.RefreshInterval = TimeSpan.FromHours(48);
            }, logs);

            var options = OptionsOf(services);

            Assert.Equal(TimeSpan.FromHours(48), options.RefreshInterval);
            Assert.Contains(logs.Entries, entry => entry.Level == LogLevel.Warning && entry.Message.Contains("RefreshInterval"));
        }

        [Fact]
        public void FrameworkDefaultRefreshInterval_DoesNotWarn() {
            var logs = new CapturingLoggerProvider();
            using var services = Build(options => {
                options.TokenValidationParameters.IssuerSigningKey = HmacKey("k1");
                options.RefreshInterval = new JwtBearerOptions().RefreshInterval;
            }, logs);

            OptionsOf(services);

            Assert.DoesNotContain(logs.Entries, entry => entry.Level >= LogLevel.Warning && entry.Message.Contains("JWT scheme"));
        }
    }
}
