using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using RuntimeApps.Authentication.Identity;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Identity.Models;

namespace RuntimeApps.Authentication.DependencyInjection {
    /// <summary>Builder for RuntimeApps core Identity integration and user mapping.</summary>
    public class RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey>
        where TUser : IdentityUser<TKey>, new()
        where TRole : IdentityRole<TKey>
        where TKey : IEquatable<TKey> {
        public RuntimeAppsAuthenticationBuilder(AuthenticationBuilder authenticationBuilder) {
            ArgumentNullException.ThrowIfNull(authenticationBuilder);
            Authentication = authenticationBuilder;
            Services = authenticationBuilder.Services;
        }

        public AuthenticationBuilder Authentication { get; }
        public IServiceCollection Services { get; }

        /// <summary>Registers the Identity managers and RuntimeApps account service. Optional workflows are opt-in.</summary>
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddAuthenticationServices() {
            Services.TryAddScoped<Features.Account.Contracts.IUserAccountService<TUser>, Features.Account.Services.UserAccountService<TUser, TKey>>();
            Services.AddHttpContextAccessor();
            Services.AddHttpClient();
            Services.TryAddScoped<IUserValidator<TUser>, UserValidator<TUser>>();
            Services.TryAddScoped<IPasswordValidator<TUser>, PasswordValidator<TUser>>();
            Services.TryAddScoped<IPasswordHasher<TUser>, PasswordHasher<TUser>>();
            Services.TryAddScoped<ILookupNormalizer, UpperInvariantLookupNormalizer>();
            Services.TryAddScoped<IRoleValidator<TRole>, RoleValidator<TRole>>();
            Services.TryAddScoped<IdentityErrorDescriber>();
            Services.TryAddScoped<ISecurityStampValidator, SecurityStampValidator<TUser>>();
            Services.TryAddScoped<ITwoFactorSecurityStampValidator, TwoFactorSecurityStampValidator<TUser>>();
            Services.TryAddScoped<IUserClaimsPrincipalFactory<TUser>, UserClaimsPrincipalFactory<TUser, TRole>>();
            Services.TryAddScoped<IUserConfirmation<TUser>, DefaultUserConfirmation<TUser>>();
            Services.TryAddScoped<Features.AccountStatus.Contracts.IAccountStatusPolicy<TUser>, Features.AccountStatus.Services.DefaultAccountStatusPolicy<TUser, TKey>>();
            Services.TryAddScoped<Features.SessionRevocation.Contracts.ISessionRevocationService<TUser>, Features.SessionRevocation.Services.SessionRevocationService<TUser, TKey>>();
            // Registered here, not by an Add...ExternalLogin method, so it also covers a provider registered by hand.
            Services.TryAddEnumerable(ServiceDescriptor.Singleton<IHostedService, Features.ExternalLogin.Services.ExternalLoginStartupValidator<TUser>>());
            AddUserManagerRegistration();
            Services.TryAddScoped<IUserManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsUserManager<TUser>>());
            AddUserManagerInterfaces();
            AddSignInManagerRegistration();
            Services.TryAddScoped<RoleManager<TRole>>();
            Services.TryAddScoped<IRoleManager<TRole>, RuntimeAppsRoleManager<TRole>>();
            AddBuiltInUserMappers();
            return this;
        }

        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddUserMapper<TUserDto, TMapper>(ServiceLifetime lifetime = ServiceLifetime.Scoped)
            where TUserDto : class where TMapper : class, IUserMapper<TUser, TUserDto> {
            Services.Replace(ServiceDescriptor.Describe(typeof(IUserMapper<TUser, TUserDto>), typeof(TMapper), lifetime));
            return this;
        }

        /// <summary>Uses a derived RuntimeApps user manager as the shared Identity manager instance.</summary>
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddUserManager<TManager>() where TManager : RuntimeAppsUserManager<TUser> {
            Services.TryAddScoped<TManager>();
            Services.Replace(ServiceDescriptor.Scoped<RuntimeAppsUserManager<TUser>>(sp => sp.GetRequiredService<TManager>()));
            Services.Replace(ServiceDescriptor.Scoped<UserManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsUserManager<TUser>>()));
            Services.Replace(ServiceDescriptor.Scoped<IUserManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsUserManager<TUser>>()));
            AddUserManagerInterfaces();
            return this;
        }

        private void AddUserManagerRegistration() {
            var nativeManager = Services.LastOrDefault(descriptor => descriptor.ServiceType == typeof(UserManager<TUser>));
            Services.TryAddScoped<RuntimeAppsUserManager<TUser>>();

            if(nativeManager == null || nativeManager.ImplementationType == typeof(UserManager<TUser>)) {
                // Replace only Identity's default registration, or add our alias when none exists.
                Services.Replace(ServiceDescriptor.Scoped<UserManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsUserManager<TUser>>()));
            }
            else {
                // Preserve an existing consumer registration. It must use the documented
                // RuntimeAppsUserManager customization point for all abstractions to share it.
                Services.Replace(ServiceDescriptor.Scoped<RuntimeAppsUserManager<TUser>>(sp =>
                    sp.GetRequiredService<UserManager<TUser>>() as RuntimeAppsUserManager<TUser>
                    ?? throw new InvalidOperationException($"The registered {typeof(UserManager<TUser>).Name} must derive from {typeof(RuntimeAppsUserManager<TUser>).Name}. Register a derived manager with AddUserManager<TManager>() so focused interfaces and SignInManager share the same instance.")));
            }
        }

        private void AddSignInManagerRegistration() {
            var nativeManager = Services.LastOrDefault(descriptor => descriptor.ServiceType == typeof(SignInManager<TUser>));
            Services.TryAddScoped<RuntimeAppsSignInManager<TUser>>();
            Services.TryAddScoped<ISignInManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsSignInManager<TUser>>());
            // Lets the sign-in manager reach the account status policy without depending on it directly: the policy
            // itself depends on ISignInManager, so a constructor dependency would be circular.
            Services.TryAddScoped<Func<RuntimeApps.Authentication.Features.AccountStatus.Contracts.IAccountStatusPolicy<TUser>>>(
                sp => () => sp.GetService<RuntimeApps.Authentication.Features.AccountStatus.Contracts.IAccountStatusPolicy<TUser>>());
            // Identity's security stamp validator asks SignInManager<TUser>, so it is aliased to the RuntimeApps manager:
            // the account status policy then applies to cookie sessions too. A consumer's own derived registration is kept.
            if(nativeManager == null || nativeManager.ImplementationType == typeof(SignInManager<TUser>))
                Services.Replace(ServiceDescriptor.Scoped<SignInManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsSignInManager<TUser>>()));
        }

        private void AddUserManagerInterfaces() {
            Services.TryAddScoped<IUserPasswordManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsUserManager<TUser>>());
            Services.TryAddScoped<IUserEmailManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsUserManager<TUser>>());
            Services.TryAddScoped<IUserPhoneNumberManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsUserManager<TUser>>());
            Services.TryAddScoped<IUserLoginManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsUserManager<TUser>>());
            Services.TryAddScoped<IUserClaimManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsUserManager<TUser>>());
            Services.TryAddScoped<IUserRoleManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsUserManager<TUser>>());
            Services.TryAddScoped<IUserTwoFactorManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsUserManager<TUser>>());
            Services.TryAddScoped<IUserLockoutManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsUserManager<TUser>>());
            Services.TryAddScoped<IUserTokenManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsUserManager<TUser>>());
            Services.TryAddScoped<IUserSecurityStampManager<TUser>>(sp => sp.GetRequiredService<RuntimeAppsUserManager<TUser>>());
        }
        /// <summary>
        /// Adds a custom two-factor method (for example email or SMS), e.g. <c>builder.AddTwoFactorMethod&lt;MyEmailMethod&gt;()</c>.
        /// The framework applies attempt limits, lockout, replay protection and throttling to it.
        /// </summary>
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddTwoFactorMethod<TMethod>() where TMethod : class, Features.TwoFactor.Contracts.ITwoFactorMethod<TUser> {
            TwoFactorBuilderExtensions.AddTwoFactorMethodCore<TUser, TMethod>(Services);
            return this;
        }
        /// <summary>
        /// Adds a custom delivery method (email, SMS) together with the Identity token provider that generates and
        /// checks its codes, for example
        /// <c>AddTwoFactorMethod&lt;MyEmailMethod, EmailTokenProvider&lt;IdentityUser&lt;int&gt;&gt;&gt;(TokenOptions.DefaultEmailProvider)</c>.
        /// <paramref name="providerName"/> must equal the method's <c>TokenProvider</c>; startup fails when it does not
        /// resolve to a registered provider. Does not replace a provider already registered under that name, for example
        /// by <c>AddDefaultTokenProviders()</c> or by another method that shares it.
        /// </summary>
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddTwoFactorMethod<TMethod, TProvider>(string providerName)
            where TMethod : class, Features.TwoFactor.Contracts.ITwoFactorMethod<TUser>
            where TProvider : class, Microsoft.AspNetCore.Identity.IUserTwoFactorTokenProvider<TUser> {
            TwoFactorBuilderExtensions.AddTwoFactorTokenProviderCore<TUser, TProvider>(Services, providerName);
            TwoFactorBuilderExtensions.AddTwoFactorMethodCore<TUser, TMethod>(Services);
            return this;
        }
        /// <summary>
        /// Registers a custom external login provider (Apple, GitHub, LinkedIn, your company IdP) with the same wiring as the
        /// built-in Google, Facebook and Microsoft providers: the provider itself, the email trust policy and
        /// <see cref="Features.ExternalLogin.Contracts.IExternalLoginService{TUser}"/>, which the login, link, unlink and list
        /// endpoints need. Registering a provider by hand without the service fails startup.
        /// <para>
        /// The default trust policy trusts a custom provider's email only when the provider sets
        /// <see cref="Features.ExternalLogin.Models.ExternalLoginProviderResult{TUser}.EmailTrustMode"/> to <c>Always</c>
        /// (the email proves mailbox ownership) or <c>Never</c>. The default <c>Verified</c> mode trusts Google only, so the
        /// email of a custom provider is ignored and an existing user who signs in gets a second account.
        /// <see cref="Features.ExternalLogin.Models.ExternalLoginProviderResult{TUser}.LoginInfo"/> must carry the provider's
        /// stable subject id as its key.
        /// </para>
        /// </summary>
        /// <typeparam name="TProvider">The provider. It is created per use, so it can take dependencies from the container.</typeparam>
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddExternalLoginProvider<TProvider>()
            where TProvider : class, Features.ExternalLogin.Contracts.IExternalLoginProvider<TUser> {
            FeatureRegistrationExtensions.AddExternalLoginProviderServices<TUser, TKey, TProvider>(Services);
            return this;
        }

        /// <summary>
        /// Registers a custom external login provider like <see cref="AddExternalLoginProvider{TProvider}()"/> and configures
        /// the options type the provider reads through <c>IOptions&lt;TOptions&gt;</c>. The options are not validated by the library.
        /// </summary>
        /// <typeparam name="TProvider">The provider.</typeparam>
        /// <typeparam name="TOptions">The provider's options type.</typeparam>
        /// <param name="configure">Sets the provider options.</param>
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddExternalLoginProvider<TProvider, TOptions>(Action<TOptions> configure)
            where TProvider : class, Features.ExternalLogin.Contracts.IExternalLoginProvider<TUser>
            where TOptions : class {
            ArgumentNullException.ThrowIfNull(configure);
            Services.AddOptions<TOptions>().Configure(configure);
            return AddExternalLoginProvider<TProvider>();
        }
        /// <summary>
        /// Adds a sink that receives every authentication event, for example
        /// <c>builder.AddAuthenticationEventSink&lt;AuditLogSink&gt;()</c>. Registers the event publisher as well. Delivery is
        /// best-effort; see <see cref="Features.AuthenticationEvents.Contracts.IAuthenticationEventSink"/>.
        /// </summary>
        /// <param name="lifetime">Scoped by default, so a sink can use a request's <c>DbContext</c>.</param>
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddAuthenticationEventSink<TSink>(ServiceLifetime lifetime = ServiceLifetime.Scoped)
            where TSink : class, Features.AuthenticationEvents.Contracts.IAuthenticationEventSink {
            AuthenticationEventsBuilderExtensions.AddAuthenticationEventSinkCore<TSink>(Services, lifetime);
            return this;
        }
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddUserMapper<TUserDto>(Func<TUser, TUserDto> toDto, Func<TUserDto, TUser> toUser) where TUserDto : class {
            ArgumentNullException.ThrowIfNull(toDto);
            ArgumentNullException.ThrowIfNull(toUser);
            Services.Replace(ServiceDescriptor.Singleton<IUserMapper<TUser, TUserDto>>(new DelegateUserMapper<TUser, TUserDto>(toDto, toUser)));
            return this;
        }
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddDefaultUserMapper<TUserDto>() where TUserDto : IdentityUserDto<TKey>, new() => AddUserMapper<TUserDto, DefaultIdentityUserMapper<TUser, TUserDto, TKey>>();

        // Compatibility wrappers keep the original public builder surface while implementation lives in focused extensions.
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddVerificationServices(Action<Features.Verification.Models.VerificationOptions> configureOptions = null) =>
            FeatureRegistrationExtensions.AddVerificationServices(this, configureOptions);
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddForgotPassword(Action<Features.PasswordRecovery.Models.ForgotPasswordOptions> configureOptions = null) =>
            FeatureRegistrationExtensions.AddForgotPassword(this, configureOptions);
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddEmailChange(Action<Features.EmailChange.Models.EmailChangeOptions> configureOptions = null) =>
            FeatureRegistrationExtensions.AddEmailChange(this, configureOptions);
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> UseJwt(string scheme, Action<Microsoft.AspNetCore.Authentication.JwtBearer.JwtBearerOptions> configure) =>
            FeatureRegistrationExtensions.UseJwt(this, scheme, configure);
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddValidators(Action<IdentityOptions> configure = null) =>
            FeatureRegistrationExtensions.AddValidators(this, configure);
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddGoogleExternalLogin(Action<Features.ExternalLogin.Models.GoogleExternalLoginOption<TUser>> configure) =>
            FeatureRegistrationExtensions.AddGoogleExternalLogin(this, configure);
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddFacebookExternalLogin(Action<Features.ExternalLogin.Models.FacebookExternalLoginOption<TUser>> configure) =>
            FeatureRegistrationExtensions.AddFacebookExternalLogin(this, configure);
        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddMicrosoftExternalLogin(Action<Features.ExternalLogin.Models.MicrosoftExternalLoginOption<TUser>> configure) =>
            FeatureRegistrationExtensions.AddMicrosoftExternalLogin(this, configure);

        public RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddStores<TUserStoreImpl, TRoleStoreImpl>()
            where TUserStoreImpl : UserStoreBase<TUser, TRole, TKey, IdentityUserClaim<TKey>, IdentityUserRole<TKey>, IdentityUserLogin<TKey>, IdentityUserToken<TKey>, IdentityRoleClaim<TKey>>, IProtectedUserStore<TUser>
            where TRoleStoreImpl : class, IRoleClaimStore<TRole> {
            Services.TryAddScoped<TUserStoreImpl>();
            Services.TryAddScoped<TRoleStoreImpl>();
            AddUserStore<IUserStore<TUser>, TUserStoreImpl>();
            AddUserStore<IUserLoginStore<TUser>, TUserStoreImpl>();
            AddUserStore<IUserClaimStore<TUser>, TUserStoreImpl>();
            AddUserStore<IUserPasswordStore<TUser>, TUserStoreImpl>();
            AddUserStore<IUserSecurityStampStore<TUser>, TUserStoreImpl>();
            AddUserStore<IUserEmailStore<TUser>, TUserStoreImpl>();
            AddUserStore<IUserLockoutStore<TUser>, TUserStoreImpl>();
            AddUserStore<IUserPhoneNumberStore<TUser>, TUserStoreImpl>();
            AddUserStore<IQueryableUserStore<TUser>, TUserStoreImpl>();
            AddUserStore<IUserTwoFactorStore<TUser>, TUserStoreImpl>();
            AddUserStore<IUserAuthenticationTokenStore<TUser>, TUserStoreImpl>();
            AddUserStore<IUserAuthenticatorKeyStore<TUser>, TUserStoreImpl>();
            AddUserStore<IUserTwoFactorRecoveryCodeStore<TUser>, TUserStoreImpl>();
            AddUserStore<IUserRoleStore<TUser>, TUserStoreImpl>();
            AddUserStore<IProtectedUserStore<TUser>, TUserStoreImpl>();
            Services.TryAddScoped<IRoleStore<TRole>>(sp => sp.GetRequiredService<TRoleStoreImpl>());
            Services.TryAddScoped<IRoleClaimStore<TRole>>(sp => sp.GetRequiredService<TRoleStoreImpl>());
            return this;
        }

        private void AddUserStore<TStore, TImplementation>() where TImplementation : class, TStore where TStore : class =>
            Services.TryAddScoped<TStore>(sp => sp.GetRequiredService<TImplementation>());

        private void AddBuiltInUserMappers() {
            Services.TryAddScoped<IUserMapper<TUser, IdentityUserDto<TKey>>, DefaultIdentityUserMapper<TUser, IdentityUserDto<TKey>, TKey>>();
            if(typeof(TKey) == typeof(string))
                Services.TryAdd(ServiceDescriptor.Scoped(typeof(IUserMapper<TUser, IdentityUserDto>), typeof(DefaultIdentityUserMapper<,,>).MakeGenericType(typeof(TUser), typeof(IdentityUserDto), typeof(TKey))));
        }
    }
}
