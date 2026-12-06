namespace RuntimeApps.Authentication.Features.Verification.Models {
    /// <summary>
    /// Error codes returned by the verification workflow. One policy applies to every purpose:
    /// <list type="bullet">
    /// <item><see cref="InvalidCode"/>: the handle or code was missing, or the code was wrong. A wrong code counts as a failed attempt.</item>
    /// <item><see cref="Unavailable"/>: there is no request that can be used: unknown handle, other purpose or channel, expired,
    /// already used, locked after too many failed attempts, superseded, or the account or destination no longer matches.</item>
    /// <item><see cref="ResendUnavailable"/>: the request is usable but cannot be resent yet (cooldown or hourly send limit).</item>
    /// <item><see cref="RateLimited"/>: starting a request would exceed the hourly send limit for the destination.</item>
    /// </list>
    /// </summary>
    public static class VerificationErrorCodes {
        public const string InvalidHandle = "InvalidVerificationHandle";
        public const string InvalidCode = "InvalidVerificationCode";
        public const string Unavailable = "VerificationRequestUnavailable";
        public const string ResendUnavailable = "VerificationResendUnavailable";
        public const string RateLimited = "VerificationRateLimited";
        public const string DestinationChanged = "VerificationDestinationChanged";
        public const string CodeGenerationFailed = "VerificationCodeGenerationFailed";
    }
}
