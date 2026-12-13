using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;

namespace RuntimeApps.Authentication.DependencyInjection {
    /// <summary>
    /// Authentication events are optional. Without these calls the library publishes nothing and does no extra work.
    /// <list type="bullet">
    /// <item><description><c>AddAuthenticationEventSink&lt;TSink&gt;()</c> registers a sink that receives every event. It also
    /// registers the publisher, so it is enough on its own.</description></item>
    /// <item><description><c>AddAuthenticationEvents()</c> sets the options (time limit, client address) and registers the
    /// publisher, for example to publish your own events without a library-provided sink.</description></item>
    /// </list>
    /// </summary>
    public static class AuthenticationEventsBuilderExtensions {
        /// <summary>Registers the event publisher and sets its options.</summary>
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddAuthenticationEvents<TUser, TRole, TKey>(
            this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, Action<AuthenticationEventOptions> configure = null)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> =>
            AddAuthenticationEventsCore(builder, null, configure);

        /// <summary>Registers the event publisher, binding options from <c>Authentication:Events</c>.</summary>
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddAuthenticationEvents<TUser, TRole, TKey>(
            this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, IConfiguration configuration, Action<AuthenticationEventOptions> configure = null)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(configuration);
            return AddAuthenticationEventsCore(builder, configuration, configure);
        }

        internal static void AddAuthenticationEventSinkCore<TSink>(IServiceCollection services, ServiceLifetime lifetime)
            where TSink : class, IAuthenticationEventSink {
            ArgumentNullException.ThrowIfNull(services);
            AddPublisher(services);
            // The same sink type is registered once, however many times this is called.
            services.TryAddEnumerable(ServiceDescriptor.Describe(typeof(IAuthenticationEventSink), typeof(TSink), lifetime));
        }

        private static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddAuthenticationEventsCore<TUser, TRole, TKey>(
            RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, IConfiguration configuration, Action<AuthenticationEventOptions> configure)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(builder);
            AddPublisher(builder.Services);
            var options = builder.Services.AddOptions<AuthenticationEventOptions>();
            if(configuration != null)
                options.Bind(configuration.GetSection(AuthenticationEventOptions.SectionName));
            if(configure != null)
                options.Configure(configure);
            return builder;
        }

        private static void AddPublisher(IServiceCollection services) {
            services.AddHttpContextAccessor();
            services.AddOptions<AuthenticationEventOptions>().ValidateOnStart();
            services.TryAddEnumerable(
                ServiceDescriptor.Singleton<IValidateOptions<AuthenticationEventOptions>, AuthenticationEventOptionsValidator>());
            services.TryAddSingleton(TimeProvider.System);
            // Scoped: sinks commonly depend on scoped services (a DbContext), and a request's events share its scope.
            services.TryAddScoped<IAuthenticationEventPublisher, AuthenticationEventPublisher>();
            // Lets the session issuers tell a login event which session they issued (cookie mode returns no token).
            services.TryAddScoped<AuthenticationSessionContext>();
        }
    }
}
