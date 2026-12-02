namespace RuntimeApps.Authentication.Features.Verification.Models {
    public sealed class VerificationOptions {
        public const string SectionName = "Authentication:Verification";

        /// <summary>
        /// When true (the default), registration checks the password against the Identity password policy before it
        /// looks up the account, so a weak password is answered with 400 for every email address. When false, the
        /// policy is only checked when a new account is created, which means a weak password gets 400 for an email
        /// that has no account and 202 for one that has, and anyone can use that difference to find out whether an
        /// email address is registered. Turn it off only if you accept that.
        /// </summary>
        public bool ValidatePasswordBeforeAccountLookup { get; set; } = true;

        public int CodeLength { get; set; } = 6;
        public TimeSpan CodeLifetime { get; set; } = TimeSpan.FromMinutes(10);
        public int MaximumFailedAttempts { get; set; } = 5;
        public TimeSpan ResendCooldown { get; set; } = TimeSpan.FromSeconds(60);
        public int MaximumSendsPerHour { get; set; } = 5;

        /// <summary>
        /// When true, external identities must complete the configured email verification workflow
        /// before the library issues an application authentication token. Defaults to false.
        /// </summary>
        public bool RequireEmailVerificationForExternalLogins { get; set; }

        public void Validate() {
            if(CodeLength is < 4 or > 12)
                throw new InvalidOperationException("Verification code length must be between 4 and 12.");
            if(CodeLifetime <= TimeSpan.Zero)
                throw new InvalidOperationException("Verification code lifetime must be positive.");
            if(MaximumFailedAttempts < 1)
                throw new InvalidOperationException("Maximum failed attempts must be at least one.");
            if(ResendCooldown < TimeSpan.Zero)
                throw new InvalidOperationException("Resend cooldown cannot be negative.");
            if(MaximumSendsPerHour < 1)
                throw new InvalidOperationException("Maximum sends per hour must be at least one.");
        }
    }
}
