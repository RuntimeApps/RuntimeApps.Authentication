namespace RuntimeApps.Authentication.Features.SessionRevocation.Contracts {
    /// <summary>
    /// The single place that ends a user's sessions after a security-relevant change.
    /// </summary>
    /// <remarks>
    /// Revoking refresh tokens stops new access tokens from being issued but does not invalidate access tokens
    /// that were already issued; rotating the security stamp is what invalidates those (cookie sessions, and
    /// JWTs when session validation is enabled). Implementations must complete both once started, so callers
    /// pass <see cref="CancellationToken.None"/> after the change they are reacting to has been saved.
    /// Each call publishes one <c>SessionsRevoked</c> authentication event (when events are registered) carrying the reason.
    /// </remarks>
    public interface ISessionRevocationService<TUser> where TUser : class {
        /// <summary>
        /// Revokes every refresh-token session of the user, then rotates the security stamp.
        /// The user has to sign in again once the access tokens already issued expire or are rejected.
        /// </summary>
        /// <param name="reason">Why, as one of <c>SessionRevocationReasons</c>. It is recorded in the audit event only.</param>
        Task RevokeAllSessionsAsync(TUser user, string reason, CancellationToken cancellationToken = default);

        /// <summary>
        /// Rotates the security stamp only: issued access artifacts are rejected, but refresh sessions survive,
        /// so a client recovers by refreshing and receives current claims.
        /// </summary>
        /// <param name="reason">Why, as one of <c>SessionRevocationReasons</c>. It is recorded in the audit event only.</param>
        Task InvalidateAccessTokensAsync(TUser user, string reason, CancellationToken cancellationToken = default);
    }
}
