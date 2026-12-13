namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>
    /// The reasons a <see cref="LoginFailed"/> event can give. They are for audit only and are never sent to the client, whose
    /// answer is the same generic failure for all of them, so these may be precise.
    /// </summary>
    public static class LoginFailureReasons {
        public const string InvalidCredentials = "invalid_credentials";
        public const string UnknownUser = "unknown_user";
        public const string EmailNotConfirmed = "email_not_confirmed";
        public const string LockedOut = "locked_out";

        /// <summary>The account status policy refused the account. <c>StatusReason</c> carries the policy's own reason.</summary>
        public const string AccountDenied = "account_denied";

        public const string InvalidSecondFactor = "invalid_second_factor";

        /// <summary>The second-factor challenge is unknown, expired, used up or out of attempts.</summary>
        public const string InvalidChallenge = "invalid_challenge";

        /// <summary>The provider did not validate the token, or the identity could not be resolved to an account.</summary>
        public const string ExternalLoginRejected = "external_login_rejected";

        /// <summary>The account must verify its email before it can sign in with a provider.</summary>
        public const string VerificationRequired = "verification_required";
    }
}
