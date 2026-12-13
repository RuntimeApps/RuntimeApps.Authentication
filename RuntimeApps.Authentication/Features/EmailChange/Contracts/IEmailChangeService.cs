using RuntimeApps.Authentication.Features.EmailChange.Models;
using RuntimeApps.Authentication.Features.Reauthentication.Models;
using RuntimeApps.Authentication.Shared.Models;

namespace RuntimeApps.Authentication.Features.EmailChange.Contracts {
    /// <summary>
    /// A verified change of the signed-in account's email address. The address is never touched until the code sent to the
    /// new address is accepted, and the change ends every session of the account.
    /// </summary>
    public interface IEmailChangeService<TUser> where TUser : class {
        /// <summary>
        /// Sends a code to <paramref name="newEmail"/> after fresh proof of control of the account. An address that another
        /// account holds, or that has reached its send limit, gets the same answer as any other address (a handle that never
        /// completes) so the caller learns nothing about other accounts.
        /// </summary>
        Task<Result<EmailChangeVerificationResponse>> StartAsync(TUser user,
                                                                 string newEmail,
                                                                 ReauthenticationModel reauthentication,
                                                                 CancellationToken cancellationToken = default);

        /// <summary>
        /// Changes the email when the code is right. The request must have been started by <paramref name="user"/>. Every
        /// failure that does not come from Identity's own validation is the same <c>InvalidEmailChange</c> error.
        /// </summary>
        Task<Result> VerifyAsync(TUser user,
                                 string verificationHandle,
                                 string code,
                                 CancellationToken cancellationToken = default);

        /// <summary>Sends a fresh code for a pending change, subject to the resend cooldown and the hourly send limit.</summary>
        Task<Result<EmailChangeVerificationResponse>> ResendAsync(string verificationHandle, CancellationToken cancellationToken = default);

        /// <summary>
        /// Sets the email of <paramref name="user"/> directly (confirmed) for an administrator, with no code. Ends every
        /// session of the account and its pending self-service changes. Returns 409 when another account holds the address,
        /// 400 for an invalid one, and succeeds without changes when the address is already the confirmed one. The caller
        /// must have authorized the administrator.
        /// </summary>
        Task<Result> SetEmailAsAdministratorAsync(TUser user, string newEmail, CancellationToken cancellationToken = default);
    }
}
