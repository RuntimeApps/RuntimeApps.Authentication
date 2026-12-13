using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.Reauthentication.Models;
using RuntimeApps.Authentication.Features.Reauthentication.Services;
using RuntimeApps.Authentication.Features.TwoFactor.Models;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Features.TwoFactor.Services {
    /// <summary>
    /// Checks fresh proof of control of an account before two-factor setup changes. The check itself is the shared
    /// <see cref="Reauthenticator{TUser}"/>; this type keeps the two-factor registration and the two-factor request model.
    /// </summary>
    public class TwoFactorReauthenticator<TUser>(IUserLockoutManager<TUser> lockoutManager,
                                                 IUserPasswordManager<TUser> passwordManager,
                                                 ISignInManager<TUser> signInManager,
                                                 IUserLoginManager<TUser> loginManager,
                                                 IEnumerable<IExternalLoginProvider<TUser>> providers)
        : Reauthenticator<TUser>(lockoutManager, passwordManager, signInManager, loginManager, providers) where TUser : class {
        /// <inheritdoc cref="Reauthenticator{TUser}.IsReauthenticatedAsync(TUser, ReauthenticationModel, CancellationToken)"/>
        public virtual Task<bool> IsReauthenticatedAsync(TUser user, TwoFactorReauthenticationModel request, CancellationToken cancellationToken = default) =>
            IsReauthenticatedAsync(user, (ReauthenticationModel)request, cancellationToken);
    }
}
