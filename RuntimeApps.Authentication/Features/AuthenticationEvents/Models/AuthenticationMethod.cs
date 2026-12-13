namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>The step of a sign-in an event refers to.</summary>
    public enum AuthenticationMethod {
        /// <summary>A user name and password.</summary>
        Password = 0,

        /// <summary>A token validated by an external provider.</summary>
        ExternalProvider = 1,

        /// <summary>The second step of a login. The primary method is not recorded with the challenge.</summary>
        TwoFactor = 2,

        /// <summary>The first session after a registration was verified.</summary>
        RegistrationVerification = 3
    }
}
