namespace RuntimeApps.Authentication.Features.TwoFactor.Models {
    /// <summary>
    /// Request to start two-factor setup. Re-authentication is always required. While two-factor is already on, a
    /// delivery method (email, SMS) can still be added, but only with a current code from a method the user already
    /// has, so a password or a stolen session alone cannot add a second factor that the attacker controls.
    /// </summary>
    public class TwoFactorSetupModel: TwoFactorReauthenticationModel {
        /// <summary>An enrolled method whose current code is given in <see cref="CurrentCode"/>. Needed only when two-factor is already on.</summary>
        public string CurrentMethod { get; set; }

        /// <summary>A current code from <see cref="CurrentMethod"/>. Needed only when two-factor is already on.</summary>
        public string CurrentCode { get; set; }
    }
}
