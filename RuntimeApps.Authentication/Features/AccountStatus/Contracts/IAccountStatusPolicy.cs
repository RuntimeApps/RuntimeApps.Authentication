using RuntimeApps.Authentication.Features.AccountStatus.Models;

namespace RuntimeApps.Authentication.Features.AccountStatus.Contracts {
    /// <summary>
    /// Decides whether an account may start or keep a session. One policy answers for password login, external login, the
    /// second login step and refresh, so account rules are written once.
    /// </summary>
    /// <remarks>
    /// The default policy checks Identity lockout (temporary), the email confirmation rule and
    /// <c>ISignInManager.CanSignInAsync</c> (permanent). Register your own implementation before the library registers its
    /// default to add rules such as an administrative disable flag or a pending deletion date on a custom user model. No base
    /// class is required: the policy receives the user type you registered.
    /// </remarks>
    public interface IAccountStatusPolicy<TUser> where TUser : class {
        /// <param name="user">The account to evaluate. A null user is denied.</param>
        /// <param name="purpose">Why the account is being evaluated.</param>
        Task<AccountStatusResult> EvaluateAsync(TUser user, AccountStatusPurpose purpose, CancellationToken cancellationToken = default);
    }
}
