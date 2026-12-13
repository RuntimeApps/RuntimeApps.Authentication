namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>What a revocation ended.</summary>
    public enum SessionRevocationScope {
        /// <summary>Every refresh session of the user, and the issued access tokens and cookie sessions.</summary>
        AllSessions = 0,

        /// <summary>One refresh session (one family of refresh tokens).</summary>
        SingleSession = 1,

        /// <summary>Only the issued access tokens and cookie sessions; refresh sessions survive.</summary>
        AccessTokensOnly = 2
    }
}
