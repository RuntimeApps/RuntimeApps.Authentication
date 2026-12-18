using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using RuntimeApps.Authentication.Features.Account.Services;
using RuntimeApps.Authentication.Features.EmailChange.Contracts;
using RuntimeApps.Authentication.Features.EmailChange.Models;
using RuntimeApps.Authentication.Features.EmailChange.Services;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.ExternalLogin.Models;
using RuntimeApps.Authentication.Features.ExternalLogin.Providers;
using RuntimeApps.Authentication.Features.ExternalLogin.Services;
using RuntimeApps.Authentication.Features.PasswordRecovery.Contracts;
using RuntimeApps.Authentication.Features.PasswordRecovery.Models;
using RuntimeApps.Authentication.Features.PasswordRecovery.Services;
using RuntimeApps.Authentication.Features.Reauthentication.Services;
using RuntimeApps.Authentication.Features.Registration.Contracts;
using RuntimeApps.Authentication.Features.Registration.Services;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Features.Verification.Services;
using RuntimeApps.Authentication.Features.Verification.Services.PurposeHandlers;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.DependencyInjection {
    /// <summary>Opt-in feature registrations. Each method only adds the named feature's services.</summary>
    public static class FeatureRegistrationExtensions {
        /// <summary>Registers Identity's standard validators if the application has not supplied validators.</summary>
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddValidators<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, Action<IdentityOptions> configure = null)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(builder);
            builder.Services.TryAddTransient<IPasswordValidator<TUser>, PasswordValidator<TUser>>();
            builder.Services.TryAddTransient<IUserValidator<TUser>, UserValidator<TUser>>();
            builder.Services.TryAddTransient<IRoleValidator<TRole>, RoleValidator<TRole>>();
            if(configure != null)
                builder.Services.Configure(configure);
            return builder;
        }
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddVerificationServices<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, IConfiguration configuration)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> =>
            AddVerificationServices(builder, configuration, null);

        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddVerificationServices<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, Action<VerificationOptions> configureOptions = null)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> =>
            AddVerificationServices(builder, null, configureOptions);

        private static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddVerificationServices<TUser, TRole, TKey>(RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, IConfiguration configuration, Action<VerificationOptions> configure)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(builder);
            var options = builder.Services.AddOptions<VerificationOptions>();
            if(configuration != null)
                options.Bind(configuration.GetSection(VerificationOptions.SectionName));
            if(configure != null)
                options.Configure(configure);
            options.Validate(o => { try { o.Validate(); return true; } catch(InvalidOperationException) { return false; } }, "Verification options are invalid. Check code length, lifetime, attempt count, cooldown, and send limit.").ValidateOnStart();
            builder.Services.AddDataProtection();
            builder.Services.Configure<IdentityOptions>(o => o.SignIn.RequireConfirmedEmail = true);
            builder.Services.TryAddSingleton(TimeProvider.System);
            builder.Services.TryAddScoped<IVerificationCodeGenerator<TUser, TKey>, RandomVerificationCodeGenerator<TUser, TKey>>();
            builder.Services.TryAddScoped<IVerificationCodeVerifier<TKey>, DataProtectionVerificationCodeVerifier<TKey>>();
            // One handler per purpose. Register another IVerificationPurposeHandler after this call to add a purpose or replace one:
            // the workflow uses the last handler registered for a purpose.
            builder.Services.TryAddEnumerable(ServiceDescriptor.Scoped<IVerificationPurposeHandler<TUser, TKey>, RegistrationVerificationHandler<TUser, TKey>>());
            builder.Services.TryAddEnumerable(ServiceDescriptor.Scoped<IVerificationPurposeHandler<TUser, TKey>, PasswordResetVerificationHandler<TUser, TKey>>());
            builder.Services.TryAddEnumerable(ServiceDescriptor.Scoped<IVerificationPurposeHandler<TUser, TKey>, EmailChangeVerificationHandler<TUser, TKey>>());
            builder.Services.TryAddScoped<IVerificationWorkflowService<TUser, TKey>, VerificationWorkflowService<TUser, TKey>>();
            builder.Services.TryAddScoped<IForgotPasswordVerificationWorkflow<TUser, TKey>, VerificationWorkflowService<TUser, TKey>>();
            builder.Services.TryAddScoped<IRegistrationService<TUser, TKey>, RegistrationService<TUser, TKey>>();
            builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IHostedService, VerificationDependenciesStartupValidator<TUser, TKey>>());
            return builder;
        }

        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddForgotPassword<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, IConfiguration configuration)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> => AddForgotPasswordCore(builder, configuration, null);
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddForgotPassword<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, IConfiguration configuration, Action<ForgotPasswordOptions> configureOptions)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> => AddForgotPasswordCore(builder, configuration, configureOptions);
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddForgotPassword<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, Action<ForgotPasswordOptions> configureOptions = null)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> => AddForgotPasswordCore(builder, null, configureOptions);
        private static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddForgotPasswordCore<TUser, TRole, TKey>(RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, IConfiguration configuration, Action<ForgotPasswordOptions> configure)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(builder);
            var options = builder.Services.AddOptions<ForgotPasswordOptions>();
            if(configuration != null)
                options.Bind(configuration.GetSection(ForgotPasswordOptions.SectionName));
            if(configure != null)
                options.Configure(configure);
            options.Validate(o => { try { o.Validate(); return true; } catch(InvalidOperationException) { return false; } }, "Forgot-password options are invalid. Link mode requires an absolute HTTPS FrontendResetUrl.").ValidateOnStart();
            builder.Services.TryAddTransient<DataProtectorTokenProvider<TUser>>();
            builder.Services.Configure<IdentityOptions>(o => o.Tokens.ProviderMap.TryAdd(TokenOptions.DefaultProvider, new TokenProviderDescriptor(typeof(DataProtectorTokenProvider<TUser>))));
            builder.Services.TryAddScoped<IForgotPasswordService<TUser, TKey>, ForgotPasswordService<TUser, TKey>>();
            builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IHostedService, VerificationDependenciesStartupValidator<TUser, TKey>>());
            return builder;
        }

        /// <summary>
        /// Registers the verified email change (<c>IEmailChangeService</c>). It builds on <c>AddVerificationServices</c>, a
        /// verification request store and a verification sender, which startup validation requires. Identity's change-email
        /// token provider (<c>IdentityOptions.Tokens.ChangeEmailTokenProvider</c>, the Default provider unless changed) is
        /// registered when no provider of that name exists yet, because the library redeems an Identity change-email token
        /// when the code is accepted. Expose the endpoints with <c>MapUpdateEmailApi</c>.
        /// </summary>
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddEmailChange<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, Action<EmailChangeOptions> configureOptions = null)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(builder);
            var emailChangeOptions = builder.Services.AddOptions<EmailChangeOptions>();
            if(configureOptions != null)
                emailChangeOptions.Configure(configureOptions);
            builder.Services.TryAddTransient<DataProtectorTokenProvider<TUser>>();
            builder.Services.Configure<IdentityOptions>(o => o.Tokens.ProviderMap.TryAdd(TokenOptions.DefaultProvider, new TokenProviderDescriptor(typeof(DataProtectorTokenProvider<TUser>))));
            builder.Services.TryAddScoped<Reauthenticator<TUser>>();
            builder.Services.TryAddScoped<IEmailChangeService<TUser>, EmailChangeService<TUser, TKey>>();
            builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IHostedService, VerificationDependenciesStartupValidator<TUser, TKey>>());
            return builder;
        }

        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> UseJwt<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, string scheme, Action<JwtBearerOptions> configure)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configure);
            builder.Services.AddOptions<JwtBearerOptions>(scheme).ValidateOnStart();
            builder.Authentication.AddJwtBearer(scheme, configure);
            AddJwtOptionsHardening(builder.Services, scheme);
            AddJwtProvider<TUser, TRole, TKey>(builder, scheme);
            builder.AddJwtSessionValidation(scheme);
            builder.AddJwtAuthenticationSessionIssuer();
            return builder;
        }

        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> UseJwt<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder,
                                                                                                      string scheme,
                                                                                                      IConfiguration configuration,
                                                                                                      Action<JwtBearerOptions> configure = null)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configuration);
            const string section = "Authentication:Jwt";
            builder.Authentication.AddJwtBearer(scheme);
            var schemeOptions = builder.Services.AddOptions<JwtBearerOptions>(scheme).Bind(configuration.GetSection(section));
            if(configure != null)
                schemeOptions.Configure(configure);
            schemeOptions.ValidateOnStart();
            AddJwtOptionsHardening(builder.Services, scheme);
            AddJwtProvider<TUser, TRole, TKey>(builder, scheme);
            builder.AddJwtSessionValidation(scheme);
            builder.AddJwtAuthenticationSessionIssuer();
            return builder;
        }

        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddJwtAuthenticationSessionIssuer<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(builder);
            if(!RegisterSessionIssuer<TUser, RuntimeApps.Authentication.Features.Account.Services.JwtAuthenticationSessionIssuer<TUser, TKey>>(builder.Services))
                return builder;
            builder.Services.AddScoped<RuntimeApps.Authentication.Features.Account.Contracts.IAuthenticationSessionIssuer<TUser>, RuntimeApps.Authentication.Features.Account.Services.JwtAuthenticationSessionIssuer<TUser, TKey>>();
            return builder;
        }

        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddCookieAuthenticationSessionIssuer<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, Action<RuntimeApps.Authentication.Features.Account.Models.CookieSessionOptions> configure = null)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(builder);
            if(!RegisterSessionIssuer<TUser, RuntimeApps.Authentication.Features.Account.Services.CookieAuthenticationSessionIssuer<TUser, TKey>>(builder.Services))
                return builder;
            builder.Services.AddOptions<RuntimeApps.Authentication.Features.Account.Models.CookieSessionOptions>().ValidateOnStart();
            builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<Microsoft.Extensions.Options.IValidateOptions<RuntimeApps.Authentication.Features.Account.Models.CookieSessionOptions>, CookieSessionValidator>());
            // Endpoint mapping looks for this to know that sessions ride on cookies, so it can require a trusted Origin.
            builder.Services.TryAddSingleton<CookieSessionMarker>();
            // Identity's security stamp validator checks the cookie while it is in use (CookieSessionOptions.ValidateSession).
            // This block runs once per application, because RegisterSessionIssuer returns false on a repeated call.
            builder.Services.AddSingleton<CookieSessionValidationConfiguration>();
            builder.Services.AddSingleton<Microsoft.Extensions.Options.IPostConfigureOptions<CookieAuthenticationOptions>>(sp => sp.GetRequiredService<CookieSessionValidationConfiguration>());
            builder.Services.AddSingleton<Microsoft.Extensions.Options.IConfigureOptions<SecurityStampValidatorOptions>>(sp => sp.GetRequiredService<CookieSessionValidationConfiguration>());
            if(configure != null)
                builder.Services.Configure(configure);
            // The application still configures the cookie through AddCookie; the validator only refuses an unsafe result at startup.
            builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<Microsoft.Extensions.Options.IValidateOptions<CookieAuthenticationOptions>, CookieSessionValidator>());
            builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IHostedService, CookieSessionStartupValidator>());
            builder.Services.AddScoped<RuntimeApps.Authentication.Features.Account.Contracts.IAuthenticationSessionIssuer<TUser>, RuntimeApps.Authentication.Features.Account.Services.CookieAuthenticationSessionIssuer<TUser, TKey>>();
            return builder;
        }

        /// <summary>
        /// Registers the session cookie scheme with hardened defaults together with the cookie session issuer, so one call
        /// replaces <c>AddCookie</c> plus <see cref="AddCookieAuthenticationSessionIssuer{TUser, TRole, TKey}"/>. The cookie is
        /// Secure, HttpOnly, <c>Path=/</c>, host-only and named with a <c>__Host-</c> prefix unless <paramref name="configure"/>
        /// says otherwise. Unauthenticated and forbidden requests answer 401 and 403 instead of redirecting.
        /// </summary>
        /// <param name="configure">Common session settings, including <see cref="RuntimeApps.Authentication.Features.Account.Models.CookieSessionOptions.TrustedOrigins"/>.</param>
        /// <param name="configureCookie">Reaches rarer cookie settings (events, ticket store). It runs after the library's
        /// defaults, and the startup validator still judges the result.</param>
        /// <exception cref="InvalidOperationException">Called twice, or the scheme is already registered by <c>AddCookie</c>.</exception>
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddCookieSession<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, Action<RuntimeApps.Authentication.Features.Account.Models.CookieSessionOptions> configure = null, Action<CookieAuthenticationOptions> configureCookie = null)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(builder);
            if(builder.Services.Any(d => d.ServiceType == typeof(CookieSessionSchemeMarker)))
                throw new InvalidOperationException("AddCookieSession was already called. The session cookie scheme is registered once.");

            // The scheme name is needed now, to register the scheme; the options themselves are configured through Options.
            var probe = new RuntimeApps.Authentication.Features.Account.Models.CookieSessionOptions();
            configure?.Invoke(probe);
            if(string.IsNullOrWhiteSpace(probe.Scheme))
                throw new InvalidOperationException("AddCookieSession requires CookieSessionOptions.Scheme to be set.");
            var scheme = probe.Scheme;

            builder.Services.AddSingleton<CookieSessionSchemeMarker>();
            AddCookieAuthenticationSessionIssuer(builder, configure);
            builder.Authentication.AddCookie(scheme);
            builder.Services.AddOptions<CookieAuthenticationOptions>(scheme)
                .Configure<Microsoft.Extensions.Options.IOptions<RuntimeApps.Authentication.Features.Account.Models.CookieSessionOptions>>((cookie, session) => {
                    var settings = session.Value;
                    cookie.Cookie.Name = settings.CookieName;
                    cookie.Cookie.Path = "/";
                    cookie.Cookie.HttpOnly = true;
                    cookie.Cookie.SecurePolicy = Microsoft.AspNetCore.Http.CookieSecurePolicy.Always;
                    cookie.Cookie.SameSite = settings.SameSite;
                    cookie.ExpireTimeSpan = settings.ExpireTimeSpan;
                    cookie.SlidingExpiration = settings.SlidingExpiration;
                    // An API answers with a status code; a redirect to a login page is for browsers navigating between pages.
                    cookie.Events.OnRedirectToLogin = context => {
                        context.Response.StatusCode = Microsoft.AspNetCore.Http.StatusCodes.Status401Unauthorized;
                        return Task.CompletedTask;
                    };
                    cookie.Events.OnRedirectToAccessDenied = context => {
                        context.Response.StatusCode = Microsoft.AspNetCore.Http.StatusCodes.Status403Forbidden;
                        return Task.CompletedTask;
                    };
                    configureCookie?.Invoke(cookie);
                });
            return builder;
        }

        private static bool RegisterSessionIssuer<TUser, TIssuer>(IServiceCollection services) where TUser : class {
            var existing = services.LastOrDefault(d => d.ServiceType == typeof(RuntimeApps.Authentication.Features.Account.Contracts.IAuthenticationSessionIssuer<TUser>));
            if(existing == null)
                return true;
            if(existing.ImplementationType == typeof(TIssuer))
                return false;
            throw new InvalidOperationException("A conflicting authentication session issuer is already registered for this user type.");
        }

        /// <summary>
        /// Secure-by-default JWT settings for one scheme: the accepted algorithms follow the configured keys unless the
        /// application lists them, and the startup validator rejects weak or missing configuration. Only this scheme is affected.
        /// </summary>
        private static void AddJwtOptionsHardening(IServiceCollection services, string scheme) {
            services.AddOptions<JwtBearerOptions>(scheme).PostConfigure(JwtSigningAlgorithms.PopulateAllowedAlgorithms);
            services.AddSingleton<Microsoft.Extensions.Options.IValidateOptions<JwtBearerOptions>>(provider =>
                new JwtBearerOptionsValidator(scheme, provider.GetService<Microsoft.Extensions.Logging.ILoggerFactory>()));
        }

        private static void AddJwtProvider<TUser, TRole, TKey>(RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, string scheme)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> =>
            builder.Services.TryAddScoped<IJwtProvider<TUser>>(services => new JwtProvider<TUser, TKey>(
                services.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<JwtBearerOptions>>().Get(scheme),
                services.GetRequiredService<Microsoft.AspNetCore.Identity.IUserClaimsPrincipalFactory<TUser>>(),
                services.GetService<Microsoft.Extensions.Options.IOptions<IdentityOptions>>()?.Value,
                SessionVersionClaimType(services.GetService<Microsoft.Extensions.Options.IOptions<RuntimeApps.Authentication.Features.Account.Models.JwtSessionValidationOptions>>()?.Value),
                services.GetService<Microsoft.Extensions.Options.IOptions<RuntimeApps.Authentication.Features.Account.Models.JwtSessionValidationOptions>>()?.Value.Domain));

        private static string SessionVersionClaimType(RuntimeApps.Authentication.Features.Account.Models.JwtSessionValidationOptions options) =>
            options is { Enabled: true } ? options.ClaimType : null;

        /// <summary>
        /// Checks every validated access token of the JWT scheme against the user's current security stamp and account status,
        /// so a password change, administrative invalidation, logout of all sessions or suspended account takes effect at once.
        /// <c>UseJwt</c> already enables it with the defaults, so call this to change the options, or for a scheme registered without <c>UseJwt</c>.
        /// Costs one user lookup per authenticated request; see <see cref="RuntimeApps.Authentication.Features.Account.Models.JwtSessionValidationOptions"/>.
        /// </summary>
        /// <param name="scheme">The JWT bearer scheme to protect.</param>
        /// <param name="configure">Sets <see cref="RuntimeApps.Authentication.Features.Account.Models.JwtSessionValidationOptions"/>, for example <c>Enabled = false</c>.</param>
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddJwtSessionValidation<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, string scheme, Action<RuntimeApps.Authentication.Features.Account.Models.JwtSessionValidationOptions> configure = null)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentException.ThrowIfNullOrWhiteSpace(scheme);
            builder.Services.AddOptions<RuntimeApps.Authentication.Features.Account.Models.JwtSessionValidationOptions>()
                .Validate(o => !string.IsNullOrWhiteSpace(o.ClaimType) && o.CacheDuration >= TimeSpan.Zero
                        && !string.IsNullOrWhiteSpace(o.Domain) && o.Domain.Length <= 256,
                    "JWT session validation: ClaimType and Domain are required (Domain up to 256 characters) and CacheDuration must not be negative.")
                .ValidateOnStart();
            if(configure != null)
                builder.Services.Configure(configure);
            if(builder.Services.Any(d => d.ImplementationInstance is JwtSessionValidationMarker marker && marker.Scheme == scheme))
                return builder;

            builder.Services.AddSingleton(new JwtSessionValidationMarker(scheme));
            builder.Services.AddMemoryCache();
            builder.Services.AddSingleton<Microsoft.Extensions.Options.IPostConfigureOptions<JwtBearerOptions>>(sp =>
                new RuntimeApps.Authentication.Features.Account.Services.JwtSessionValidationConfiguration<TUser>(scheme,
                    sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<RuntimeApps.Authentication.Features.Account.Models.JwtSessionValidationOptions>>()));
            return builder;
        }

        private sealed record JwtSessionValidationMarker(string Scheme);

        /// <summary>
        /// The one registration path for every external login provider, built-in or custom: the provider, the email trust
        /// policy and <see cref="IExternalLoginService{TUser}"/>. Registering the same provider twice adds it once, and a
        /// policy or service the application registered earlier is kept. Used by
        /// <c>RuntimeAppsAuthenticationBuilder.AddExternalLoginProvider</c> and the <c>Add...ExternalLogin</c> methods.
        /// </summary>
        internal static void AddExternalLoginProviderServices<TUser, TKey, TProvider>(IServiceCollection services)
            where TUser : IdentityUser<TKey> where TKey : IEquatable<TKey> where TProvider : class, IExternalLoginProvider<TUser> {
            services.TryAddEnumerable(ServiceDescriptor.Transient<IExternalLoginProvider<TUser>, TProvider>());
            services.TryAddScoped<IExternalLoginEmailTrustPolicy<TUser>, DefaultExternalLoginEmailTrustPolicy<TUser>>();
            services.TryAddScoped<IExternalLoginService<TUser>, ExternalLoginService<TUser, TKey>>();
        }

        private static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddProvider<TUser, TRole, TKey, TOption, TProvider>(RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> b, IConfiguration c, Action<TOption> configure)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey>
            where TOption : BaseExternalLoginOption, new() where TProvider : class, IExternalLoginProvider<TUser> {
            ArgumentNullException.ThrowIfNull(b);
            var o = b.Services.AddOptions<TOption>();
            if(c != null)
                o.Bind(c.GetSection(TOptionSection<TOption>.Name));
            if(configure != null)
                o.Configure(configure);
            o.Validate(x => !string.IsNullOrWhiteSpace(x.ClientId) && !string.IsNullOrWhiteSpace(x.ClientSecret), "External login requires ClientId and ClientSecret.").ValidateOnStart();
            AddExternalLoginProviderServices<TUser, TKey, TProvider>(b.Services);
            return b;
        }
        private static class TOptionSection<T> { public static string Name => typeof(T).Name.StartsWith("Google", StringComparison.Ordinal) ? "Authentication:ExternalLogin:Google" : typeof(T).Name.StartsWith("Facebook", StringComparison.Ordinal) ? "Authentication:ExternalLogin:Facebook" : "Authentication:ExternalLogin:Microsoft"; }
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddGoogleExternalLogin<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> b, Action<GoogleExternalLoginOption<TUser>> configure) where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> => AddProvider<TUser, TRole, TKey, GoogleExternalLoginOption<TUser>, GoogleExternalLoginProvider<TUser>>(b, null, configure);
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddGoogleExternalLogin<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> b, IConfiguration c, Action<GoogleExternalLoginOption<TUser>> configure = null) where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> => AddProvider<TUser, TRole, TKey, GoogleExternalLoginOption<TUser>, GoogleExternalLoginProvider<TUser>>(b, c, configure);
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddFacebookExternalLogin<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> b, Action<FacebookExternalLoginOption<TUser>> configure) where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> => AddProvider<TUser, TRole, TKey, FacebookExternalLoginOption<TUser>, FacebookExternalLoginProvider<TUser>>(b, null, configure);
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddFacebookExternalLogin<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> b, IConfiguration c, Action<FacebookExternalLoginOption<TUser>> configure = null) where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> => AddProvider<TUser, TRole, TKey, FacebookExternalLoginOption<TUser>, FacebookExternalLoginProvider<TUser>>(b, c, configure);
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddMicrosoftExternalLogin<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> b, Action<MicrosoftExternalLoginOption<TUser>> configure) where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> => AddProvider<TUser, TRole, TKey, MicrosoftExternalLoginOption<TUser>, MicrosoftExternalLoginProvider<TUser>>(b, null, configure);
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddMicrosoftExternalLogin<TUser, TRole, TKey>(this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> b, IConfiguration c, Action<MicrosoftExternalLoginOption<TUser>> configure = null) where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> => AddProvider<TUser, TRole, TKey, MicrosoftExternalLoginOption<TUser>, MicrosoftExternalLoginProvider<TUser>>(b, c, configure);
    }
}
