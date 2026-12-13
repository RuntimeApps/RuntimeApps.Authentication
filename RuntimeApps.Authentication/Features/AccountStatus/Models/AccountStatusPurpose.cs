namespace RuntimeApps.Authentication.Features.AccountStatus.Models {
    /// <summary>Why an account status is being evaluated. A policy may apply different rules to different purposes.</summary>
    public enum AccountStatusPurpose {
        /// <summary>The password was verified and a session or second step is about to start.</summary>
        PasswordLogin = 0,

        /// <summary>
        /// An external provider identity was resolved to an account. The email confirmation rule is not applied for this
        /// purpose, because the external-login email gate decides it, so a user who registered by email and never confirmed it
        /// can still sign in through a provider.
        /// </summary>
        ExternalLogin = 1,

        /// <summary>The second login step is being completed or a code is being sent.</summary>
        TwoFactor = 2,

        /// <summary>A refresh token is being exchanged for a new session.</summary>
        Refresh = 3,

        /// <summary>An already issued cookie or access token is being validated.</summary>
        SessionValidation = 4,

        /// <summary>
        /// A pending registration was verified and its first session is about to be issued. The email is already confirmed
        /// at this point.
        /// </summary>
        RegistrationCompletion = 5
    }
}
