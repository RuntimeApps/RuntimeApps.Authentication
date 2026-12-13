namespace RuntimeApps.Authentication.Features.RateLimiting.Models {
    /// <summary>
    /// Names of the abuse-control policies applied to the public authentication endpoints. The same names are used
    /// as the <see cref="Contracts.IAuthenticationRateLimiter"/> policy key, as keys of
    /// <see cref="AuthenticationRateLimitOptions.Policies"/>, and as ASP.NET Core rate-limiter policy names when the
    /// application opts in with <c>UseAspNetCoreRateLimiting</c>.
    /// </summary>
    public static class AuthenticationRateLimitPolicies {
        /// <summary>Password login. The subject is the submitted user name.</summary>
        public const string Login = "auth-login";

        /// <summary>Login with an external provider token.</summary>
        public const string ExternalLogin = "auth-external-login";

        /// <summary>Public registration.</summary>
        public const string Register = "auth-register";

        /// <summary>Submitting a registration verification code.</summary>
        public const string VerifyRegistration = "auth-register-verify";

        /// <summary>Resending a registration verification code.</summary>
        public const string ResendRegistration = "auth-register-resend";

        /// <summary>Requesting a password reset.</summary>
        public const string ForgotPassword = "auth-forgot-password";

        /// <summary>Completing a password reset.</summary>
        public const string ResetPassword = "auth-reset-password";

        /// <summary>Changing the password of the signed-in account. The subject is the account id.</summary>
        public const string ChangePassword = "auth-password-change";

        /// <summary>Linking an external login to the signed-in account. The subject is the account id.</summary>
        public const string LinkExternalLogin = "auth-external-link";

        /// <summary>Refreshing a session.</summary>
        public const string Refresh = "auth-refresh";

        /// <summary>Completing a login with a second factor.</summary>
        public const string TwoFactorLogin = "auth-two-factor-login";

        /// <summary>Delivering a second-factor code (email, SMS) for a pending login.</summary>
        public const string TwoFactorSend = "auth-two-factor-send";

        /// <summary>Setting up, confirming or disabling two-factor on the signed-in account. The subject is the account id.</summary>
        public const string TwoFactorManagement = "auth-two-factor-management";

        /// <summary>Starting an email change on the signed-in account. The subject is the account id.</summary>
        public const string EmailChange = "auth-email-change";

        /// <summary>Submitting the code of an email change. The subject is the verification handle.</summary>
        public const string VerifyEmailChange = "auth-email-change-verify";

        /// <summary>Resending the code of an email change. The subject is the verification handle.</summary>
        public const string ResendEmailChange = "auth-email-change-resend";
    }
}
