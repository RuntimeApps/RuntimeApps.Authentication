using RuntimeApps.Authentication.Features.RefreshTokens.Models;
namespace RuntimeApps.Authentication.Features.RefreshTokens.Contracts {
    public interface IRefreshTokenService<TKey>
        where TKey : IEquatable<TKey> {
        Task<RefreshTokenSession<TKey>> CreateSessionAsync(
            TKey userId,
            string sessionName = null,
            CancellationToken cancellationToken = default);
        /// <summary>Returns null for unknown, expired, revoked, or reused credentials.</summary>
        Task<RefreshTokenSession<TKey>> RotateAsync(
            string refreshToken,
            CancellationToken cancellationToken = default);
        Task<bool> RevokeAsync(string refreshToken, CancellationToken cancellationToken = default);

        /// <summary>
        /// Ends the session of a refresh token because its owner logged out, and returns the id of the session that was ended
        /// (null when the token is unknown). The default implementation ends the session without reporting its id.
        /// The built-in service also publishes the <c>SessionsRevoked</c> authentication event, which
        /// <see cref="RevokeAsync"/> does not: that method is also used for internal cleanup, which is not a logout.
        /// </summary>
        async Task<Guid?> RevokeSessionAsync(string refreshToken, CancellationToken cancellationToken = default) {
            await RevokeAsync(refreshToken, cancellationToken);
            return null;
        }
        Task<int> RevokeAllAsync(TKey userId, CancellationToken cancellationToken = default);
    }
}
