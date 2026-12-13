namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>A session was issued: a login completed, a second step completed, or a registration was verified.</summary>
    /// <param name="Method">The step that completed the sign-in.</param>
    /// <param name="Provider">The external provider, only for <see cref="AuthenticationMethod.ExternalProvider"/>.</param>
    /// <param name="SecondFactorMethod">The second-factor method that was answered, only for <see cref="AuthenticationMethod.TwoFactor"/>.</param>
    /// <param name="SessionId">The refresh-token session, when refresh tokens are in use. Null otherwise.</param>
    public sealed record LoginSucceeded(AuthenticationMethod Method,
                                        string Provider = null,
                                        string SecondFactorMethod = null,
                                        Guid? SessionId = null)
        : AuthenticationEvent(AuthenticationEventNames.LoginSucceeded);

    /// <summary>A sign-in was refused. The subject is set only when the attempt could be tied to an existing account.</summary>
    /// <param name="Method">The step that failed.</param>
    /// <param name="Reason">One of <see cref="LoginFailureReasons"/>.</param>
    /// <param name="Provider">A registered external provider; never a value taken from the request.</param>
    /// <param name="SecondFactorMethod">A registered second-factor method; never a value taken from the request.</param>
    /// <param name="StatusReason">The account status policy's reason, when <paramref name="Reason"/> is <c>account_denied</c> or <c>locked_out</c>.</param>
    public sealed record LoginFailed(AuthenticationMethod Method,
                                     string Reason,
                                     string Provider = null,
                                     string SecondFactorMethod = null,
                                     string StatusReason = null)
        : AuthenticationEvent(AuthenticationEventNames.LoginFailed, AuthenticationEventOutcome.Failure);
}
