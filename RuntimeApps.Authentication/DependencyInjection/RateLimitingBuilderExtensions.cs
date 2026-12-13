using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.RateLimiting.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Services;

namespace RuntimeApps.Authentication.DependencyInjection {
    /// <summary>
    /// Abuse control for the public authentication endpoints is optional. Choose one of:
    /// <list type="bullet">
    /// <item><description><c>AddAuthenticationRateLimiter</c>: the library counts attempts itself, per client address and
    /// per account, in process memory.</description></item>
    /// <item><description><c>UseAspNetCoreRateLimiting</c>: the endpoints are tagged with the policy names in
    /// <see cref="AuthenticationRateLimitPolicies"/>, and you define those policies with ASP.NET Core's
    /// <c>AddRateLimiter</c> and <c>UseRateLimiter</c>. Middleware runs before the request body is read, so this route
    /// cannot limit per user name.</description></item>
    /// <item><description>Neither: the library does not throttle, and your gateway has to.</description></item>
    /// </list>
    /// Both can be used together. Neither shares counters between instances; see <see cref="IAuthenticationRateLimiter"/>.
    /// </summary>
    public static class RateLimitingBuilderExtensions {
        /// <summary>
        /// Registers the built-in in-process <see cref="IAuthenticationRateLimiter"/>. A limiter that is already
        /// registered is kept. To use your own (for example a Redis-backed one), register it as a singleton before or
        /// after this call; the last registration wins.
        /// </summary>
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddAuthenticationRateLimiter<TUser, TRole, TKey>(
            this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, Action<AuthenticationRateLimitOptions> configure = null)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> =>
            AddAuthenticationRateLimiterCore(builder, null, configure);

        /// <summary>Registers the built-in limiter, binding options from <c>Authentication:RateLimiting</c>.</summary>
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddAuthenticationRateLimiter<TUser, TRole, TKey>(
            this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, IConfiguration configuration, Action<AuthenticationRateLimitOptions> configure = null)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(configuration);
            return AddAuthenticationRateLimiterCore(builder, configuration, configure);
        }

        /// <summary>
        /// Tags the authentication endpoints with the policy names in <see cref="AuthenticationRateLimitPolicies"/> so
        /// ASP.NET Core's rate limiter can apply them. Define a policy of each name with <c>AddRateLimiter</c> and add
        /// <c>UseRateLimiter()</c> to the pipeline. A name that is tagged but not defined makes ASP.NET Core fail the
        /// request, so define all the policies for the endpoints you map. Call this before the endpoints are mapped.
        /// </summary>
        public static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> UseAspNetCoreRateLimiting<TUser, TRole, TKey>(
            this RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(builder);
            builder.Services.TryAddSingleton<AspNetCoreRateLimitingMarker>();
            return builder;
        }

        private static RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> AddAuthenticationRateLimiterCore<TUser, TRole, TKey>(
            RuntimeAppsAuthenticationBuilder<TUser, TRole, TKey> builder, IConfiguration configuration, Action<AuthenticationRateLimitOptions> configure)
            where TUser : IdentityUser<TKey>, new() where TRole : IdentityRole<TKey> where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(builder);
            var options = builder.Services.AddOptions<AuthenticationRateLimitOptions>();
            if(configuration != null)
                options.Bind(configuration.GetSection(AuthenticationRateLimitOptions.SectionName));
            if(configure != null)
                options.Configure(configure);
            options.ValidateOnStart();
            builder.Services.TryAddEnumerable(
                ServiceDescriptor.Singleton<IValidateOptions<AuthenticationRateLimitOptions>, AuthenticationRateLimitOptionsValidator>());
            builder.Services.TryAddSingleton<IAuthenticationRateLimiter, InProcessAuthenticationRateLimiter>();
            return builder;
        }
    }
}
