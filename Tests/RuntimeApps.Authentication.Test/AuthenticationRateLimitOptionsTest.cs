using RuntimeApps.Authentication.Features.RateLimiting.Models;

namespace RuntimeApps.Authentication.Test {
    public class AuthenticationRateLimitOptionsTest {
        private static readonly string[] AllPolicyNames = typeof(AuthenticationRateLimitPolicies)
            .GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
            .Where(field => field.IsLiteral && field.FieldType == typeof(string))
            .Select(field => (string)field.GetRawConstantValue())
            .ToArray();

        [Fact]
        public void Defaults_AreValid() {
            new AuthenticationRateLimitOptions().Validate();
        }

        [Fact]
        public void EveryPolicyName_HasAnExplicitDefaultThatLimitsSomething() {
            var options = new AuthenticationRateLimitOptions();

            Assert.NotEmpty(AllPolicyNames);
            foreach(var name in AllPolicyNames) {
                Assert.True(options.Policies.TryGetValue(name, out var policy), $"{name} has no default policy.");
                Assert.True(policy.ClientPermitLimit > 0, $"{name} has no client limit by default.");
            }
        }

        [Fact]
        public void PolicyNames_AreUniqueAndLookupIsCaseInsensitive() {
            Assert.Equal(AllPolicyNames.Length, AllPolicyNames.Distinct(StringComparer.OrdinalIgnoreCase).Count());
            var options = new AuthenticationRateLimitOptions();

            Assert.True(options.Policies.ContainsKey(AuthenticationRateLimitPolicies.Login.ToUpperInvariant()));
        }

        [Fact]
        public void Login_DefaultsUseTheAccountDimensions() {
            var login = new AuthenticationRateLimitOptions().Policies[AuthenticationRateLimitPolicies.Login];

            Assert.True(login.SubjectClientPermitLimit > 0);
            Assert.True(login.SubjectPermitLimit > login.SubjectClientPermitLimit);
        }

        [Fact]
        public void ChangingOnePolicy_KeepsTheOthers() {
            var options = new AuthenticationRateLimitOptions();
            var before = options.Policies[AuthenticationRateLimitPolicies.Register].ClientPermitLimit;

            options.Policies[AuthenticationRateLimitPolicies.Login].ClientPermitLimit = 99;

            Assert.Equal(before, options.Policies[AuthenticationRateLimitPolicies.Register].ClientPermitLimit);
            options.Validate();
        }

        [Theory]
        [InlineData(-1)]
        [InlineData(AuthenticationRateLimitPolicyOptions.MaximumLimit + 1)]
        public void Validate_RejectsLimitsOutOfRange(int limit) {
            foreach(var set in new Action<AuthenticationRateLimitPolicyOptions>[] {
                policy => policy.ClientPermitLimit = limit,
                policy => policy.SubjectClientPermitLimit = limit,
                policy => policy.SubjectPermitLimit = limit,
            }) {
                var options = new AuthenticationRateLimitOptions();
                set(options.Policies[AuthenticationRateLimitPolicies.Login]);

                Assert.Throws<InvalidOperationException>(options.Validate);
            }
        }

        [Theory]
        [InlineData(0)]
        [InlineData(999)]
        [InlineData(86_400_001)]
        public void Validate_RejectsWindowsOutOfRange(int milliseconds) {
            var options = new AuthenticationRateLimitOptions();
            options.Policies[AuthenticationRateLimitPolicies.Login].Window = TimeSpan.FromMilliseconds(milliseconds);

            Assert.Throws<InvalidOperationException>(options.Validate);
        }

        [Fact]
        public void Validate_AllowsTurningEveryDimensionOff() {
            var options = new AuthenticationRateLimitOptions();
            var login = options.Policies[AuthenticationRateLimitPolicies.Login];
            login.ClientPermitLimit = 0;
            login.SubjectClientPermitLimit = 0;
            login.SubjectPermitLimit = 0;

            options.Validate();
        }

        [Fact]
        public void Validate_RejectsBlankNamesAndMissingSettings() {
            var blank = new AuthenticationRateLimitOptions();
            blank.Policies[" "] = new AuthenticationRateLimitPolicyOptions();
            var missing = new AuthenticationRateLimitOptions();
            missing.Policies["custom"] = null;

            Assert.Throws<InvalidOperationException>(blank.Validate);
            Assert.Throws<InvalidOperationException>(missing.Validate);
        }

        [Fact]
        public void Result_FactoriesDescribeTheDecision() {
            Assert.True(AuthenticationRateLimitResult.Allowed.IsAllowed);
            Assert.Null(AuthenticationRateLimitResult.Allowed.RetryAfter);

            var rejected = AuthenticationRateLimitResult.Rejected(TimeSpan.FromSeconds(7));
            Assert.False(rejected.IsAllowed);
            Assert.Equal(TimeSpan.FromSeconds(7), rejected.RetryAfter);
            Assert.False(AuthenticationRateLimitResult.Rejected().IsAllowed);
        }
    }
}
