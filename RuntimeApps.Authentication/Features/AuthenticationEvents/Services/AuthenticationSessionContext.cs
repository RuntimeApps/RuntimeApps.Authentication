namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Services {
    /// <summary>
    /// Carries the id of the session that was issued during the current request, so a login event can name it even in cookie
    /// mode, where no token is returned to the caller. Scoped to the request; set only by the library's session issuers. It
    /// holds an id, never a credential.
    /// </summary>
    public sealed class AuthenticationSessionContext {
        /// <summary>The refresh-token session issued in this request, or null when none was issued (or refresh tokens are off).</summary>
        public Guid? SessionId { get; internal set; }
    }
}
