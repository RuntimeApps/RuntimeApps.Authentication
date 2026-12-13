using RuntimeApps.Authentication.Features.TwoFactor.Models;
using RuntimeApps.Authentication.Shared.Models;

namespace RuntimeApps.Authentication.Features.TwoFactor.Contracts {
    /// <summary>
    /// Two-factor management for the signed-in account: status, setup, confirmation and disabling. The service
    /// owns the security rules (re-authentication, lockout counting, replay protection); the HTTP layer only maps
    /// requests and results.
    /// </summary>
    public interface ITwoFactorManagementService<TUser> where TUser : class {
        /// <summary>Returns whether two-factor is on and which registered methods the user has enrolled. Contains no secrets.</summary>
        Task<TwoFactorStatus> GetStatusAsync(TUser user, CancellationToken cancellationToken = default);

        /// <summary>
        /// Starts enrollment of <paramref name="method"/> and returns the data the client needs (for the authenticator, the
        /// shared key and otpauth URI; delivery methods send a code and return no secret). Requires re-authentication.
        /// While two-factor is off, any method can be set up. While it is on, only a delivery method can be added, and
        /// only with a current code from an already enrolled method (<see cref="TwoFactorSetupModel.CurrentMethod"/>);
        /// that code is recorded as used. The result may contain secrets and must not be cached.
        /// Failures: BadRequest (unknown method, method not available for the account, missing current code), Forbidden
        /// (re-authentication or current code failed), Conflict (authenticator while enabled, or method already enrolled),
        /// Locked (account locked out).
        /// </summary>
        Task<Result<TwoFactorEnrollmentInfo>> BeginSetupAsync(TUser user,
                                                              string method,
                                                              TwoFactorSetupModel request,
                                                              CancellationToken cancellationToken = default);

        /// <summary>
        /// Confirms a started setup with a code from the new method and turns two-factor on. The code is recorded in the
        /// used-code ledger, so it cannot be replayed. Wrong or replayed codes count toward Identity lockout. Every other
        /// method's stored enrollment is cleared first, so an abandoned setup cannot count as enrolled.
        /// Failures: BadRequest (unknown method, incorrect code), Conflict (already enabled), Locked (account locked out).
        /// </summary>
        Task<Result<TwoFactorStatus>> ConfirmSetupAsync(TUser user,
                                                        string method,
                                                        string code,
                                                        CancellationToken cancellationToken = default);

        /// <summary>
        /// Turns two-factor off. Needs fresh re-authentication and a current code from an enrolled method, so a stolen
        /// session or a leaked password alone cannot remove the second factor. The code goes into the used-code ledger,
        /// wrong or replayed codes count toward lockout, and every method clears its stored enrollment (the authenticator
        /// key is rotated). Failures: BadRequest (unknown method), Forbidden (re-authentication failed, incorrect code or
        /// method not enrolled), Conflict (not enabled), Locked (account locked out).
        /// </summary>
        Task<Result<TwoFactorStatus>> DisableAsync(TUser user, TwoFactorDisableModel request, CancellationToken cancellationToken = default);

        /// <summary>
        /// Administrative reset: removes the second factor from <paramref name="user"/>, who is normally not the caller.
        /// This method performs no authorization and no re-authentication: the caller (for the HTTP API, the route group
        /// the application protects) must ensure only trusted administrators can reach it. Two-factor is switched off and
        /// every registered method clears its stored enrollment (the authenticator key is rotated). Refresh tokens are
        /// revoked when the refresh token feature is registered, because a reset is normally run on an account that may
        /// be compromised. Nothing secret is returned and no session is issued. The operation is idempotent: resetting an
        /// account without two-factor succeeds and still clears stale enrollment. A locked-out account can be reset.
        /// </summary>
        Task<Result> ResetAsync(TUser user, CancellationToken cancellationToken = default);
    }
}
