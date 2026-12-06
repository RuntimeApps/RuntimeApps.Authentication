using Microsoft.AspNetCore.Identity;

namespace RuntimeApps.Authentication.Identity.Contracts {
    /// <summary>
    /// Rotates a user's security stamp. Everything bound to the stamp (cookie sessions, session-validated
    /// access tokens, pending Identity reset and confirmation tokens, email and SMS two-factor codes) stops
    /// being valid when it changes.
    /// </summary>
    public interface IUserSecurityStampManager<TUser> where TUser : class {
        Task<IdentityResult> UpdateSecurityStampAsync(TUser user);

        Task<string> GetSecurityStampAsync(TUser user);
    }
}
