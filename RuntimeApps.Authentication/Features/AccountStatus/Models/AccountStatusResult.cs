namespace RuntimeApps.Authentication.Features.AccountStatus.Models {
    /// <summary>
    /// The result of <c>IAccountStatusPolicy.EvaluateAsync</c>. <see cref="Reason"/> is for logs and audit events only and must
    /// never be copied into an HTTP response, because it can reveal that an account exists or why it is denied.
    /// </summary>
    public readonly record struct AccountStatusResult(AccountStatusOutcome Outcome, string Reason = null) {
        public static AccountStatusResult Allowed { get; } = new(AccountStatusOutcome.Allowed);

        public static AccountStatusResult Temporary(string reason) => new(AccountStatusOutcome.Temporary, reason);

        public static AccountStatusResult Permanent(string reason) => new(AccountStatusOutcome.Permanent, reason);

        public bool IsAllowed => Outcome == AccountStatusOutcome.Allowed;
    }
}
