namespace RuntimeApps.Authentication.Features.RateLimiting.Models {
    /// <summary>
    /// Options for the built-in in-process limiter. Bound from <see cref="SectionName"/>. Every policy in
    /// <see cref="AuthenticationRateLimitPolicies"/> has a default; override only the ones you need.
    /// </summary>
    public sealed class AuthenticationRateLimitOptions {
        public const string SectionName = "Authentication:RateLimiting";

        /// <summary>
        /// Limits by policy name (case-insensitive). A policy name that is not listed here is not limited by the
        /// built-in limiter.
        /// </summary>
        public IDictionary<string, AuthenticationRateLimitPolicyOptions> Policies { get; } = CreateDefaults();

        public void Validate() {
            foreach(var (name, policy) in Policies) {
                if(string.IsNullOrWhiteSpace(name))
                    throw new InvalidOperationException("A rate-limit policy needs a name.");
                if(policy == null)
                    throw new InvalidOperationException($"Rate-limit policy '{name}' has no settings.");
                policy.Validate(name);
            }
        }

        private static Dictionary<string, AuthenticationRateLimitPolicyOptions> CreateDefaults() =>
            new(StringComparer.OrdinalIgnoreCase) {
                [AuthenticationRateLimitPolicies.Login] = new() {
                    ClientPermitLimit = 30,
                    SubjectClientPermitLimit = 5,
                    SubjectPermitLimit = 20
                },
                [AuthenticationRateLimitPolicies.ExternalLogin] = new() { ClientPermitLimit = 20 },
                [AuthenticationRateLimitPolicies.Register] = new() { ClientPermitLimit = 5 },
                [AuthenticationRateLimitPolicies.VerifyRegistration] = new() { ClientPermitLimit = 20 },
                [AuthenticationRateLimitPolicies.ResendRegistration] = new() { ClientPermitLimit = 5 },
                [AuthenticationRateLimitPolicies.ForgotPassword] = new() { ClientPermitLimit = 5 },
                [AuthenticationRateLimitPolicies.ResetPassword] = new() { ClientPermitLimit = 10 },
                [AuthenticationRateLimitPolicies.ChangePassword] = new() {
                    ClientPermitLimit = 10,
                    SubjectPermitLimit = 10
                },
                [AuthenticationRateLimitPolicies.LinkExternalLogin] = new() {
                    ClientPermitLimit = 10,
                    SubjectPermitLimit = 10
                },
                [AuthenticationRateLimitPolicies.Refresh] = new() { ClientPermitLimit = 30 },
                [AuthenticationRateLimitPolicies.TwoFactorLogin] = new() { ClientPermitLimit = 10 },
                [AuthenticationRateLimitPolicies.TwoFactorSend] = new() { ClientPermitLimit = 10 },
                [AuthenticationRateLimitPolicies.TwoFactorManagement] = new() {
                    ClientPermitLimit = 10,
                    SubjectPermitLimit = 10
                },
                [AuthenticationRateLimitPolicies.EmailChange] = new() {
                    ClientPermitLimit = 10,
                    SubjectPermitLimit = 10
                },
                [AuthenticationRateLimitPolicies.VerifyEmailChange] = new() { ClientPermitLimit = 20 },
                [AuthenticationRateLimitPolicies.ResendEmailChange] = new() { ClientPermitLimit = 5 },
            };
    }
}
