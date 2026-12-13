namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>An administrator added a user to a role. <c>ActorUserId</c> is the administrator.</summary>
    public sealed record RoleAssigned(string Role)
        : AuthenticationEvent(AuthenticationEventNames.RoleAssigned);

    public sealed record RoleRemoved(string Role)
        : AuthenticationEvent(AuthenticationEventNames.RoleRemoved);

    /// <summary>An administrator added a claim to a user. Only the claim type is recorded; a value can be sensitive.</summary>
    public sealed record ClaimAdded(string ClaimType)
        : AuthenticationEvent(AuthenticationEventNames.ClaimAdded);

    public sealed record ClaimRemoved(string ClaimType)
        : AuthenticationEvent(AuthenticationEventNames.ClaimRemoved);
}
