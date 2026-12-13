using RuntimeApps.Authentication.Features.Verification.Models;

namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>An account was created: a registration, an administrator's provisioning (<c>ActorUserId</c> is set), or a first external login.</summary>
    /// <param name="Provider">The external provider, when the account was created by a provider login.</param>
    public sealed record UserRegistered(string Provider = null)
        : AuthenticationEvent(AuthenticationEventNames.UserRegistered);

    /// <summary>A verification request was created and its code sent. The destination and the handle are not recorded.</summary>
    public sealed record VerificationStarted(VerificationPurpose Purpose, VerificationChannel Channel)
        : AuthenticationEvent(AuthenticationEventNames.VerificationStarted);

    /// <summary>A verification request was completed with the right code.</summary>
    public sealed record VerificationSucceeded(VerificationPurpose Purpose, VerificationChannel Channel)
        : AuthenticationEvent(AuthenticationEventNames.VerificationSucceeded);

    /// <summary>A code was refused. <paramref name="Reason"/> is one of the verification error codes.</summary>
    public sealed record VerificationFailed(VerificationPurpose Purpose, VerificationChannel Channel, string Reason)
        : AuthenticationEvent(AuthenticationEventNames.VerificationFailed, AuthenticationEventOutcome.Failure);
}
