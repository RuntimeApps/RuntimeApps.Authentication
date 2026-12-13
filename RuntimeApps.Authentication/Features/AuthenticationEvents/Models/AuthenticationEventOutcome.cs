namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>Whether the event reports something that happened or something that was refused.</summary>
    public enum AuthenticationEventOutcome {
        Success = 0,
        Failure = 1
    }
}
