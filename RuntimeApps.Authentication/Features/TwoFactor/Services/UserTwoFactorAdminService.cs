using Microsoft.AspNetCore.Identity;
using RuntimeApps.Authentication.Features.RefreshTokens.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;

namespace RuntimeApps.Authentication.Features.TwoFactor.Services;

public class UserTwoFactorAdminService<TUser, TKey> : IUserTwoFactorAdminService<TUser>
    where TUser : IdentityUser<TKey>
    where TKey : IEquatable<TKey> {
    private readonly IEnumerable<ITwoFactorMethod<TUser>> _methods;
    private readonly IUserTwoFactorManager<TUser> _twoFactorManager;
    private readonly IRefreshTokenService<TKey> _refreshTokens;

    public UserTwoFactorAdminService(
        IEnumerable<ITwoFactorMethod<TUser>> methods,
        IUserTwoFactorManager<TUser> twoFactorManager,
        IServiceProvider services) {
        _methods = methods;
        _twoFactorManager = twoFactorManager;
        // Optional feature: refresh tokens may not be registered in every application.
        _refreshTokens = services.GetService(typeof(IRefreshTokenService<TKey>)) as IRefreshTokenService<TKey>;
    }

    /// <remarks>
    /// Order: the flag is turned off first, so there is never a moment with two-factor on and no secret, then every
    /// method clears its enrollment, and only then are refresh tokens revoked. A failure part-way leaves two-factor
    /// off, and the call can simply be repeated.
    /// </remarks>
    public virtual async Task<Result> ResetAsync(TUser user, CancellationToken cancellationToken = default) {
        ArgumentNullException.ThrowIfNull(user);
        cancellationToken.ThrowIfCancellationRequested();

        var disabled = await _twoFactorManager.SetTwoFactorEnabledAsync(user, false);
        if(!disabled.Succeeded)
            throw new InvalidOperationException("Two-factor authentication could not be disabled.");
        foreach(var method in _methods) {
            cancellationToken.ThrowIfCancellationRequested();
            await method.ClearEnrollmentAsync(user, cancellationToken);
        }

        // The reset has already happened; revocation must not be skipped because the request was aborted.
        if(_refreshTokens != null)
            await _refreshTokens.RevokeAllAsync(user.Id, CancellationToken.None);
        return new Result();
    }
}
