using RuntimeApps.Authentication.Features.AccountStatus.Models;

namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>Failed attempts locked the account. Emitted once, when the lockout starts.</summary>
    /// <param name="LockoutEnd">When the lockout ends, if known.</param>
    public sealed record AccountLockedOut(DateTimeOffset? LockoutEnd = null)
        : AuthenticationEvent(AuthenticationEventNames.AccountLockedOut, AuthenticationEventOutcome.Failure);

    /// <summary>
    /// The account status policy refused a refresh. Login failures report the same decision through
    /// <see cref="LoginFailed"/> with <see cref="LoginFailureReasons.AccountDenied"/>.
    /// </summary>
    /// <param name="Purpose">What was being evaluated.</param>
    /// <param name="Status">Temporary (for example a lockout) or permanent (for example a disabled account).</param>
    /// <param name="StatusReason">The policy's own reason. For audit only; it is never sent to the client.</param>
    public sealed record AccountStatusDenied(AccountStatusPurpose Purpose, AccountStatusOutcome Status, string StatusReason)
        : AuthenticationEvent(AuthenticationEventNames.AccountStatusDenied, AuthenticationEventOutcome.Failure);
}
