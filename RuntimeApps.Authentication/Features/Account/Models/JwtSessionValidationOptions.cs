namespace RuntimeApps.Authentication.Features.Account.Models {
    /// <summary>
    /// Controls whether a signed, unexpired access token is also checked against the user's current security stamp and
    /// account status on every request.
    /// </summary>
    /// <remarks>
    /// A JWT is valid until it expires unless the server checks something about the user. With validation enabled each
    /// request loads the user, so a password change, an administrative invalidation, a logout of all sessions or a
    /// suspended account stops working at once instead of after the token's lifetime. That is one user lookup (plus the
    /// account status policy) per authenticated request; <see cref="CacheDuration"/> trades that cost for a delay.
    /// Refresh token revocation alone never affects access tokens that were already issued.
    /// </remarks>
    public sealed class JwtSessionValidationOptions {
        /// <summary>
        /// Whether issued tokens carry a session version and the API rejects tokens whose version no longer matches.
        /// Defaults to <c>true</c>. When <c>false</c> no claim is issued and nothing is checked, so an access token stays
        /// valid until it expires. Tokens issued without the claim (for example by a custom <c>IJwtProvider</c> or by an
        /// older version) are rejected while this is <c>true</c>.
        /// </summary>
        public bool Enabled { get; set; } = true;

        /// <summary>
        /// Name of the claim that carries the session version: a one-way hash of the security stamp, never the stamp itself.
        /// Defaults to <c>session_version</c>.
        /// </summary>
        public string ClaimType { get; set; } = "session_version";

        /// <summary>
        /// A separator mixed into the hash of the security stamp. Defaults to <c>runtimeapps.session-version.v1:</c>.
        /// Applications that share users (and so security stamps) can use different values so that a token of one is not
        /// accepted by the other, and changing the value signs everyone out of their access tokens at once. It is not a
        /// secret and not a security boundary: tokens are signed, so a guessed value lets nobody forge one. Every instance
        /// that issues or validates tokens of the same application must use the same value, and a custom
        /// <c>JwtProvider</c> must be given the same value.
        /// </summary>
        public string Domain { get; set; } = RuntimeApps.Authentication.Features.Account.Services.JwtSessionVersion.DefaultDomain;

        /// <summary>
        /// How long a successful check is remembered in this process, per user and session version. Defaults to
        /// <see cref="TimeSpan.Zero"/>: every request checks the user. A positive value saves the lookup but delays every
        /// revocation, suspension and deletion by up to that long, and each server instance has its own memory. Must not be negative.
        /// </summary>
        public TimeSpan CacheDuration { get; set; } = TimeSpan.Zero;
    }
}
