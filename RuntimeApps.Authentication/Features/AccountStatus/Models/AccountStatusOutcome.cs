namespace RuntimeApps.Authentication.Features.AccountStatus.Models {
    /// <summary>
    /// The decision of an account status policy. The numeric order is deliberate: <c>default(AccountStatusOutcome)</c> is
    /// <see cref="Permanent"/>, so a policy that forgets to set an outcome denies instead of allowing.
    /// </summary>
    public enum AccountStatusOutcome {
        /// <summary>The account is denied and the denial is not expected to end by itself (disabled, pending deletion, email not confirmed).</summary>
        Permanent = 0,

        /// <summary>The account is denied for now and the denial ends by itself (an Identity lockout).</summary>
        Temporary = 1,

        /// <summary>The account may sign in or keep its session.</summary>
        Allowed = 2
    }
}
