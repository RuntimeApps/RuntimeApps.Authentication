using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.AccountStatus.Contracts;
using RuntimeApps.Authentication.Features.AccountStatus.Models;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Features.AccountStatus.Services {
    /// <summary>
    /// The rules the library applied before the policy existed, in one place: Identity lockout is temporary; an email that is
    /// not confirmed, or a <c>CanSignIn</c> refusal for a confirmed account, is permanent.
    /// </summary>
    /// <remarks>
    /// An account with an unconfirmed email may still sign in when it has an external login and
    /// <c>VerificationOptions.RequireEmailVerificationForExternalLogins</c> is off. For <see cref="AccountStatusPurpose.ExternalLogin"/>
    /// the email rule is skipped entirely, because the external-login email gate decides it. <c>CanSignIn</c> is consulted only
    /// for confirmed accounts, since Identity's own rule would otherwise refuse every unconfirmed account.
    /// </remarks>
    public class DefaultAccountStatusPolicy<TUser, TKey>(IUserLockoutManager<TUser> lockoutManager,
                                                         IUserLoginManager<TUser> loginManager,
                                                         ISignInManager<TUser> signInManager,
                                                         IOptions<VerificationOptions> verificationOptions): IAccountStatusPolicy<TUser>
        where TUser : IdentityUser<TKey>
        where TKey : IEquatable<TKey> {

        public virtual async Task<AccountStatusResult> EvaluateAsync(TUser user, AccountStatusPurpose purpose, CancellationToken cancellationToken = default) {
            cancellationToken.ThrowIfCancellationRequested();
            if(user == null)
                return AccountStatusResult.Permanent("user_not_found");

            if(await lockoutManager.IsLockedOutAsync(user))
                return AccountStatusResult.Temporary("locked_out");

            if(!user.EmailConfirmed) {
                if(purpose == AccountStatusPurpose.ExternalLogin || await UnconfirmedAccountMaySignInAsync(user))
                    return AccountStatusResult.Allowed;
                return AccountStatusResult.Permanent("email_not_confirmed");
            }

            return await signInManager.CanSignInAsync(user)
                ? AccountStatusResult.Allowed
                : AccountStatusResult.Permanent("sign_in_not_allowed");
        }

        private async Task<bool> UnconfirmedAccountMaySignInAsync(TUser user) =>
            !verificationOptions.Value.RequireEmailVerificationForExternalLogins &&
            (await loginManager.GetLoginsAsync(user)).Count > 0;
    }
}
