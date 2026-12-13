namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>An external identity was attached to an account.</summary>
    /// <param name="Provider">The registered provider.</param>
    /// <param name="LinkedDuringLogin">True when a trusted-email login linked it, false when the signed-in user linked it.</param>
    /// <param name="UnconfirmedAccountNeutralized">True when the account had never confirmed its email, so its password was removed and its sessions ended first.</param>
    public sealed record ExternalLoginLinked(string Provider, bool LinkedDuringLogin, bool UnconfirmedAccountNeutralized)
        : AuthenticationEvent(AuthenticationEventNames.ExternalLoginLinked);

    /// <summary>An external identity was removed from an account.</summary>
    public sealed record ExternalLoginUnlinked(string Provider)
        : AuthenticationEvent(AuthenticationEventNames.ExternalLoginUnlinked);
}
