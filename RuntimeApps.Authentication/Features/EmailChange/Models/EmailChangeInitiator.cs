namespace RuntimeApps.Authentication.Features.EmailChange.Models {
    /// <summary>Who changed an account's email address.</summary>
    public enum EmailChangeInitiator {
        /// <summary>The account's owner, after verifying the new address.</summary>
        User,
        /// <summary>An administrator, directly.</summary>
        Administrator
    }
}
