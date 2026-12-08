using Microsoft.AspNetCore.Identity;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using RuntimeApps.Authentication.Features.RefreshTokens.Contracts;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Features.SessionRevocation.Services {
    /// <summary>Default <see cref="ISessionRevocationService{TUser}"/>.</summary>
    public sealed class SessionRevocationService<TUser, TKey>(
        IUserSecurityStampManager<TUser> stampManager,
        IRefreshTokenService<TKey> refreshTokens = null,
        IAuthenticationEventPublisher eventPublisher = null) : ISessionRevocationService<TUser>
        where TUser : IdentityUser<TKey>
        where TKey : IEquatable<TKey> {
        public async Task RevokeAllSessionsAsync(TUser user, string reason, CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(user);
            ArgumentException.ThrowIfNullOrWhiteSpace(reason);
            cancellationToken.ThrowIfCancellationRequested();

            // Refresh tokens first: once the stamp is rotated a client recovers by refreshing, so the refresh
            // sessions must already be gone. Refresh tokens are optional; applications without them still rotate the stamp.
            if(refreshTokens != null)
                await refreshTokens.RevokeAllAsync(user.Id, CancellationToken.None);
            await RotateStampAsync(user);
            // Published only once the sessions are really ended: a failed rotation throws above and records nothing.
            await eventPublisher.PublishForAsync(new SessionsRevoked(SessionRevocationScope.AllSessions, reason), (object)user.Id);
        }

        public async Task InvalidateAccessTokensAsync(TUser user, string reason, CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(user);
            ArgumentException.ThrowIfNullOrWhiteSpace(reason);
            cancellationToken.ThrowIfCancellationRequested();
            await RotateStampAsync(user);
            await eventPublisher.PublishForAsync(new SessionsRevoked(SessionRevocationScope.AccessTokensOnly, reason), (object)user.Id);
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
