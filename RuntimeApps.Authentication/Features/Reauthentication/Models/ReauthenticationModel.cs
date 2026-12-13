namespace RuntimeApps.Authentication.Features.Reauthentication.Models {
    /// <summary>
    /// Fresh proof of control of the signed-in account, required before a sensitive change: the current password, or a
    /// fresh token from a provider that is already linked to the account. Request models for such changes derive from it.
    /// </summary>
    public class ReauthenticationModel {
        /// <summary>Current password. Accepted when the account has a password.</summary>
        public string CurrentPassword { get; set; }

        /// <summary>Provider of an already-linked identity used for re-authentication.</summary>
        public string ReauthenticationProvider { get; set; }

        /// <summary>Fresh token from <see cref="ReauthenticationProvider"/>.</summary>
        public string ReauthenticationToken { get; set; }
    }
}
