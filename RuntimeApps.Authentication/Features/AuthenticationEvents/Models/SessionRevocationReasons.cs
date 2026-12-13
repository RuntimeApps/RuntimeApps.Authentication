namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>What caused a <see cref="SessionsRevoked"/> event.</summary>
    public static class SessionRevocationReasons {
        public const string Logout = "logout";
        public const string LogoutAll = "logout_all";
        public const string PasswordChanged = "password_changed";
        public const string PasswordAdded = "password_added";
        public const string PasswordReset = "password_reset";
        public const string EmailChanged = "email_changed";
        public const string TwoFactorReset = "two_factor_reset";
        public const string ExternalLoginUnlinked = "external_login_unlinked";

        /// <summary>An unconfirmed account had its password removed so a verified provider identity could be linked.</summary>
        public const string AccountNeutralized = "account_neutralized";

        public const string RolesChanged = "roles_changed";
        public const string ClaimsChanged = "claims_changed";
        public const string AdministratorRevoked = "administrator_revoked";
        public const string RefreshTokenReuse = "refresh_token_reuse";
        public const string AccountDenied = "account_denied";
    }
}
