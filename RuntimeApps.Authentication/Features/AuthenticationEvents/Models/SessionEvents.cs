namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>A refresh token that was already used came back. This is the sign of a stolen token.</summary>
    /// <param name="SessionId">The refresh-token session (family) the token belonged to.</param>
    /// <param name="FamilyRevoked">True when the whole session was ended, which is the default behavior.</param>
    public sealed record RefreshTokenReuseDetected(Guid SessionId, bool FamilyRevoked)
        : AuthenticationEvent(AuthenticationEventNames.RefreshTokenReuseDetected, AuthenticationEventOutcome.Failure);

    /// <summary>Sessions were ended.</summary>
    /// <param name="Scope">What was ended.</param>
    /// <param name="Reason">One of <see cref="SessionRevocationReasons"/>.</param>
    /// <param name="SessionId">The session, when exactly one was ended and its id is known.</param>
    public sealed record SessionsRevoked(SessionRevocationScope Scope, string Reason, Guid? SessionId = null)
        : AuthenticationEvent(AuthenticationEventNames.SessionsRevoked);
}
