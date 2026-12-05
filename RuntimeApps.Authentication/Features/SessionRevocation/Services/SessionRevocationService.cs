using Microsoft.AspNetCore.Identity;
using RuntimeApps.Authentication.Features.RefreshTokens.Contracts;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Features.SessionRevocation.Services {
    /// <summary>Default <see cref="ISessionRevocationService{TUser}"/>.</summary>
    public sealed class SessionRevocationService<TUser, TKey>(
        IUserSecurityStampManager<TUser> stampManager,
        IRefreshTokenService<TKey> refreshTokens = null) : ISessionRevocationService<TUser>
        where TUser : IdentityUser<TKey>
        where TKey : IEquatable<TKey> {
        public async Task RevokeAllSessionsAsync(TUser user, CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(user);
            cancellationToken.ThrowIfCancellationRequested();

            // Refresh tokens first: once the stamp is rotated a client recovers by refreshing, so the refresh
            // sessions must already be gone. Refresh tokens are optional; applications without them still rotate the stamp.
            if(refreshTokens != null)
                await refreshTokens.RevokeAllAsync(user.Id, CancellationToken.None);
            await RotateStampAsync(user);
        }

        public Task InvalidateAccessTokensAsync(TUser user, CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(user);
            cancellationToken.ThrowIfCancellationRequested();
            return RotateStampAsync(user);
        }

        private async Task RotateStampAsync(TUser user) {
            var result = await stampManager.UpdateSecurityStampAsync(user);
            // A silent failure would leave issued access tokens valid, so it is reported to the caller.
            // The message deliberately omits the Identity errors.
            if(!result.Succeeded)
                throw new InvalidOperationException("The security stamp could not be rotated, so previously issued access tokens may still be valid.");
        }
    }
}
