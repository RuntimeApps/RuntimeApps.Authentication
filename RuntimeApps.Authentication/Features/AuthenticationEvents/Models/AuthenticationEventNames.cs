namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>The stable names of the library's events. They are part of the contract and do not change between versions.</summary>
    public static class AuthenticationEventNames {
        public const string LoginSucceeded = "login.succeeded";
        public const string LoginFailed = "login.failed";
        public const string UserRegistered = "user.registered";
        public const string VerificationStarted = "verification.started";
        public const string VerificationSucceeded = "verification.succeeded";
        public const string VerificationFailed = "verification.failed";
        public const string PasswordChanged = "password.changed";
        public const string PasswordAdded = "password.added";
        public const string PasswordReset = "password.reset";
        public const string EmailChanged = "email.changed";
        public const string TwoFactorEnabled = "two_factor.enabled";
        public const string TwoFactorDisabled = "two_factor.disabled";
        public const string TwoFactorMethodEnrolled = "two_factor.method_enrolled";
        public const string TwoFactorReset = "two_factor.reset";
        public const string ExternalLoginLinked = "external_login.linked";
        public const string ExternalLoginUnlinked = "external_login.unlinked";
        public const string RefreshTokenReuseDetected = "refresh_token.reuse_detected";
        public const string SessionsRevoked = "sessions.revoked";
        public const string AccountLockedOut = "account.locked_out";
        public const string AccountStatusDenied = "account.status_denied";
        public const string RoleAssigned = "role.assigned";
        public const string RoleRemoved = "role.removed";
        public const string ClaimAdded = "claim.added";
        public const string ClaimRemoved = "claim.removed";
    }
}
