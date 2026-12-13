using RuntimeApps.Authentication.Features.Reauthentication.Models;

namespace RuntimeApps.Authentication.Features.TwoFactor.Models {
    /// <summary>
    /// Fresh proof of control of the account, required before two-factor setup changes: the current password,
    /// or a fresh token from a provider that is already linked to the account.
    /// </summary>
    public class TwoFactorReauthenticationModel: ReauthenticationModel {
    }
}
