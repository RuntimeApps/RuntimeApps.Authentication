using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.Account.Services;
using RuntimeApps.Authentication.Features.AccountStatus.Contracts;
using RuntimeApps.Authentication.Features.AccountStatus.Models;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
namespace RuntimeApps.Authentication.Identity {
    internal class RuntimeAppsSignInManager<TUser>: SignInManager<TUser>, ISignInManager<TUser>
        where TUser : class {
        // True when AddTwoFactor registered API-based two-factor login. Checked by registration, not by resolving the
        // service, because that service depends on the sign-in manager.
        private readonly bool _twoFactorFeature;
        // Resolved on use: the account status policy depends on ISignInManager, so it cannot be a constructor dependency.
        private readonly IServiceProvider _services;

        public RuntimeAppsSignInManager(UserManager<TUser> userManager, IHttpContextAccessor contextAccessor, IUserClaimsPrincipalFactory<TUser> claimsFactory, IOptions<IdentityOptions> optionsAccessor, ILogger<SignInManager<TUser>> logger, IAuthenticationSchemeProvider schemes, IUserConfirmation<TUser> confirmation, IServiceProviderIsService serviceProviderIsService = null, IServiceProvider services = null) : base(userManager, contextAccessor, claimsFactory, optionsAccessor, logger, schemes, confirmation) {
            _services = services;
            _twoFactorFeature = serviceProviderIsService?.IsService(typeof(ITwoFactorLoginService<TUser>)) == true;
            // Identity signs the session out of its own application scheme by default, which is not registered here.
            // Rejecting a stale cookie session signs out the scheme that actually carries it.
            if(serviceProviderIsService?.IsService(typeof(CookieSessionMarker)) == true
                && services?.GetService(typeof(IOptions<CookieSessionOptions>)) is IOptions<CookieSessionOptions> session)
                AuthenticationScheme = session.Value.Scheme;
        }

        /// <remarks>
        /// Identity's security stamp validator asks this while a cookie session is in use. Besides the stamp, the registered
        /// account status policy decides whether the account may still hold a session, so a suspended or no longer
        /// confirmed account loses its cookie session even though its stamp did not change.
        /// </remarks>
        public override async Task<bool> ValidateSecurityStampAsync(TUser user, string securityStamp) {
            if(!await base.ValidateSecurityStampAsync(user, securityStamp))
                return false;
            if(_services?.GetService(typeof(IAccountStatusPolicy<TUser>)) is not IAccountStatusPolicy<TUser> policy)
                return true;
            var status = await policy.EvaluateAsync(user, AccountStatusPurpose.SessionValidation, Context?.RequestAborted ?? CancellationToken.None);
            return status.IsAllowed;
        }

        /// <remarks>
        /// Identity decides whether to reset the failed-access count after a correct password with a private check that
        /// only recognizes Identity token providers. A user enrolled in a library method that is not an Identity provider
        /// (for example SMS) would get the count reset at every password step, so wrong second-factor codes would never
        /// reach lockout. When API two-factor login is registered and the second step is required, the count is kept.
        /// </remarks>
        public override async Task<SignInResult> CheckPasswordSignInAsync(TUser user, string password, bool lockoutOnFailure) {
            ArgumentNullException.ThrowIfNull(user);
            if(!_twoFactorFeature || !await IsTfaEnabled(user))
                return await base.CheckPasswordSignInAsync(user, password, lockoutOnFailure);

            var error = await PreSignInCheck(user);
            if(error != null)
                return error;
            if(await UserManager.CheckPasswordAsync(user, password))
                return SignInResult.Success;

            if(UserManager.SupportsUserLockout && lockoutOnFailure) {
                await UserManager.AccessFailedAsync(user);
                if(await UserManager.IsLockedOutAsync(user))
                    return await LockedOut(user);
            }
            return SignInResult.Failed;
        }

        protected override async Task<SignInResult> SignInOrTwoFactorAsync(TUser user, bool isPersistent, string loginProvider = null, bool bypassTwoFactor = false) {
            if(!bypassTwoFactor && await IsTfaEnabled(user)) {
                return SignInResult.TwoFactorRequired;
            }

            return SignInResult.Success;
        }

        protected virtual async Task<bool> IsTfaEnabled(TUser user) {
            if(!UserManager.SupportsUserTwoFactor || !await UserManager.GetTwoFactorEnabledAsync(user))
                return false;
            // With API two-factor login registered, the flag alone decides. Requiring a valid provider here
            // would let a flagged user sign in with the password alone, so the gate must fail closed.
            if(_twoFactorFeature)
                return true;
            return (await UserManager.GetValidTwoFactorProvidersAsync(user)).Count > 0;
        }
    }
}
