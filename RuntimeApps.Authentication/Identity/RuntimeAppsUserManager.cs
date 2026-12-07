using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using RuntimeApps.Authentication.Identity.Contracts;
namespace RuntimeApps.Authentication.Identity {
    public class RuntimeAppsUserManager<TUser>: UserManager<TUser>,
        IUserManager<TUser>, IUserPasswordManager<TUser>, IUserEmailManager<TUser>,
        IUserPhoneNumberManager<TUser>, IUserLoginManager<TUser>, IUserClaimManager<TUser>,
        IUserRoleManager<TUser>, IUserTwoFactorManager<TUser>, IUserLockoutManager<TUser>,
        IUserTokenManager<TUser>, IUserSecurityStampManager<TUser>
        where TUser : class {
        private readonly IServiceProvider _eventServices;

        public RuntimeAppsUserManager(IUserStore<TUser> store,
                                      IOptions<IdentityOptions> optionsAccessor,
                                      IPasswordHasher<TUser> passwordHasher,
                                      IEnumerable<IUserValidator<TUser>> userValidators,
                                      IEnumerable<IPasswordValidator<TUser>> passwordValidators,
                                      ILookupNormalizer keyNormalizer,
                                      IdentityErrorDescriber errors,
                                      IServiceProvider services,
                                      ILogger<UserManager<TUser>> logger) : base(store, optionsAccessor, passwordHasher, userValidators, passwordValidators, keyNormalizer, errors, services, logger) {
            _eventServices = services;
        }

        /// <summary>
        /// Counts a failed access like Identity does and, when that failure starts a lockout, publishes
        /// <see cref="AccountLockedOut"/> once. Password sign-in and the second-factor step both end here, so one hook covers both.
        /// Nothing is published when authentication events are not registered, or when the account was already locked out.
        /// </summary>
        public override async Task<IdentityResult> AccessFailedAsync(TUser user) {
            var publisher = _eventServices?.GetService<IAuthenticationEventPublisher>();
            if(publisher == null)
                return await base.AccessFailedAsync(user);

            var wasLockedOut = IsLockedOutAt(await GetLockoutEndDateAsync(user));
            var result = await base.AccessFailedAsync(user);
            if(!result.Succeeded || wasLockedOut)
                return result;

            var lockoutEnd = await GetLockoutEndDateAsync(user);
            if(IsLockedOutAt(lockoutEnd))
                await publisher.PublishForAsync(new AccountLockedOut(lockoutEnd), await GetUserIdAsync(user));
            return result;
        }

        // Identity itself compares with the wall clock here, so the transition is detected the same way.
        private static bool IsLockedOutAt(DateTimeOffset? lockoutEnd) => lockoutEnd.HasValue && lockoutEnd.Value > DateTimeOffset.UtcNow;
    }
}
