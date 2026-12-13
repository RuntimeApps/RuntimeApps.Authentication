using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Features.RateLimiting.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Services;
using RuntimeApps.Authentication.Shared.Extensions;

namespace RuntimeApps.Authentication.Endpoints.RateLimiting {
    /// <summary>How endpoints take part in the optional abuse controls. See <c>RateLimitingBuilderExtensions</c>.</summary>
    internal static class AuthenticationRateLimitEndpointExtensions {
        /// <summary>
        /// Counts the request with the registered <see cref="IAuthenticationRateLimiter"/>. Returns null when the request may
        /// proceed, including when no limiter is registered, and the 429 response to return otherwise. Call it before any
        /// work is done for the request.
        /// </summary>
        /// <param name="subject">What the request targets (user name, account id), or null when the policy has none.</param>
        internal static async ValueTask<IResult> CheckRateLimitAsync(this HttpContext context, string policy, string subject = null) {
            ArgumentNullException.ThrowIfNull(context);
            var limiter = context.RequestServices.GetService<IAuthenticationRateLimiter>();
            if(limiter == null)
                return null;

            var result = await limiter.AcquireAsync(
                new AuthenticationRateLimitRequest(policy, context.Connection.RemoteIpAddress, subject), context.RequestAborted);
            return result.IsAllowed ? null : PublicErrorFactory.CreateTooManyRequests(result.RetryAfter);
        }

        /// <summary>
        /// Tags the endpoint with the ASP.NET Core rate-limiter policy <paramref name="policy"/> when the application opted in
        /// with <c>UseAspNetCoreRateLimiting</c>. Does nothing otherwise, because ASP.NET Core fails requests for a policy
        /// name that was never defined.
        /// </summary>
        internal static TBuilder WithAuthenticationRateLimit<TBuilder>(this TBuilder builder, IEndpointRouteBuilder endpoints, string policy)
            where TBuilder : IEndpointConventionBuilder {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(endpoints);
            if(endpoints.ServiceProvider.GetService<AspNetCoreRateLimitingMarker>() != null)
                builder.RequireRateLimiting(policy);
            return builder;
        }
    }
}
