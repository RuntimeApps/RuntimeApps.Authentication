namespace RuntimeApps.Authentication.Features.RateLimiting.Models {
    /// <summary>
    /// Limits for one policy. Each limit counts attempts within <see cref="Window"/>. A limit of zero turns that
    /// dimension off. The built-in limiter checks the dimensions in the order client, subject and client, subject, and
    /// stops at the first one that rejects, so a blocked client cannot use up another caller's allowance.
    /// </summary>
    public sealed class AuthenticationRateLimitPolicyOptions {
        public const int MaximumLimit = 100_000;

        /// <summary>Attempts allowed from one client address (IPv6 clients are grouped by /64 prefix).</summary>
        public int ClientPermitLimit { get; set; }

        /// <summary>Attempts allowed for one subject from one client address.</summary>
        public int SubjectClientPermitLimit { get; set; }

        /// <summary>
        /// Attempts allowed for one subject across all clients. This is a ceiling for distributed guessing, kept higher
        /// than <see cref="SubjectClientPermitLimit"/> so one attacker cannot lock the real owner out for long.
        /// </summary>
        public int SubjectPermitLimit { get; set; }

        /// <summary>Length of the counting window. Default one minute.</summary>
        public TimeSpan Window { get; set; } = TimeSpan.FromMinutes(1);

        public void Validate(string policyName) {
            ValidateLimit(ClientPermitLimit, policyName, nameof(ClientPermitLimit));
            ValidateLimit(SubjectClientPermitLimit, policyName, nameof(SubjectClientPermitLimit));
            ValidateLimit(SubjectPermitLimit, policyName, nameof(SubjectPermitLimit));
            if(Window < TimeSpan.FromSeconds(1) || Window > TimeSpan.FromDays(1))
                throw new InvalidOperationException($"The rate-limit window of policy '{policyName}' must be between 1 second and 1 day.");
        }

        private static void ValidateLimit(int value, string policyName, string property) {
            if(value is < 0 or > MaximumLimit)
                throw new InvalidOperationException($"{property} of rate-limit policy '{policyName}' must be between 0 and {MaximumLimit}. Zero turns it off.");
        }
    }
}
