using RuntimeApps.Authentication.Features.EmailChange.Models;

namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>The signed-in user changed the password.</summary>
    public sealed record PasswordChanged()
        : AuthenticationEvent(AuthenticationEventNames.PasswordChanged);

    /// <summary>An account that had no password (a provider-only account) got one.</summary>
    public sealed record PasswordAdded()
        : AuthenticationEvent(AuthenticationEventNames.PasswordAdded);

    /// <summary>The password was reset with a recovery credential.</summary>
    public sealed record PasswordReset()
        : AuthenticationEvent(AuthenticationEventNames.PasswordReset);

    /// <summary>The email address of the account changed. The old and the new address are not recorded.</summary>
    public sealed record EmailChanged(EmailChangeInitiator Initiator)
        : AuthenticationEvent(AuthenticationEventNames.EmailChanged);
}
