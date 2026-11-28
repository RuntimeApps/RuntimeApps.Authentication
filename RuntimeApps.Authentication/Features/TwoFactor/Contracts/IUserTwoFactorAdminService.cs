using RuntimeApps.Authentication.Shared.Models;

namespace RuntimeApps.Authentication.Features.TwoFactor.Contracts;

/// <summary>
/// Administrative two-factor operations on another user's account. This service performs no authorization: the caller
/// (for the HTTP API, the route group the application protects) must ensure only trusted administrators can reach it.
/// </summary>
public interface IUserTwoFactorAdminService<TUser> where TUser : class {
    /// <summary>
    /// Removes the second factor from <paramref name="user"/>: two-factor is switched off and every registered method
    /// clears its stored enrollment (the authenticator key is rotated). Refresh tokens are revoked when the refresh
    /// token feature is registered, because a reset is normally run on an account that may be compromised. Nothing
    /// secret is returned and no session is issued. The operation is idempotent: resetting an account without
    /// two-factor succeeds and still clears stale enrollment. A locked-out account can be reset.
    /// </summary>
    Task<Result> ResetAsync(TUser user, CancellationToken cancellationToken = default);
}
