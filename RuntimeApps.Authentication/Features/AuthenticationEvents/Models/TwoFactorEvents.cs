namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>Two-factor authentication was turned on after the first method was confirmed.</summary>
    /// <param name="Method">The registered method name.</param>
    public sealed record TwoFactorEnabled(string Method)
        : AuthenticationEvent(AuthenticationEventNames.TwoFactorEnabled);

    /// <summary>Two-factor authentication was turned off by its owner.</summary>
    /// <param name="Method">The registered method whose code was used to turn it off.</param>
    public sealed record TwoFactorDisabled(string Method)
        : AuthenticationEvent(AuthenticationEventNames.TwoFactorDisabled);

    /// <summary>A delivery method was added to an account that already has two-factor authentication on.</summary>
    public sealed record TwoFactorMethodEnrolled(string Method)
        : AuthenticationEvent(AuthenticationEventNames.TwoFactorMethodEnrolled);

    /// <summary>An administrator removed the second factor from the account. <c>ActorUserId</c> is the administrator.</summary>
    public sealed record TwoFactorReset()
        : AuthenticationEvent(AuthenticationEventNames.TwoFactorReset);
}
