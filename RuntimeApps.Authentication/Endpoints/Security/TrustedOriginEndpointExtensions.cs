using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.Account.Services;
using RuntimeApps.Authentication.Shared.Extensions;
using RuntimeApps.Authentication.Shared.Security;

namespace RuntimeApps.Authentication.Endpoints.Security {
    /// <summary>CSRF protection for endpoints that act on a browser's cookies.</summary>
    public static class TrustedOriginEndpointExtensions {
        /// <summary>
        /// Rejects state-changing requests (anything but GET, HEAD, OPTIONS and TRACE) whose <c>Origin</c> header is missing, is
        /// not a valid origin, or is neither the origin of the request itself nor listed in
        /// <see cref="CookieSessionOptions.TrustedOrigins"/>. The answer is 403 with a problem body whose <c>code</c> is
        /// <c>forbidden_origin</c>, and the endpoint does no work.
        /// </summary>
        /// <remarks>
        /// Use it on your own endpoints that rely on a cookie for authentication; the library applies it to its own endpoints
        /// when the cookie session issuer is registered. It works on a single endpoint or on a whole route group. Behind a
        /// reverse proxy, configure forwarded headers so the request's own scheme and host are the public ones. CORS is not a
        /// substitute: allowing an origin in a CORS policy does not trust it here, and this check does not allow it in CORS.
        /// </remarks>
        public static TBuilder RequireTrustedOrigin<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder {
            ArgumentNullException.ThrowIfNull(builder);
            builder.AddEndpointFilter(static async (invocation, next) => {
                var context = invocation.HttpContext;
                var method = context.Request.Method;
                if(HttpMethods.IsGet(method) || HttpMethods.IsHead(method) || HttpMethods.IsOptions(method) || HttpMethods.IsTrace(method))
                    return await next(invocation);

                var trusted = context.RequestServices.GetRequiredService<IOptions<CookieSessionOptions>>().Value.TrustedOrigins;
                if(!TrustedOriginPolicy.IsTrusted(context.Request, trusted))
                    return PublicErrorFactory.CreateForbiddenOrigin();
                return await next(invocation);
            });
            return builder;
        }

        /// <summary>
        /// Applies <see cref="RequireTrustedOrigin{TBuilder}"/> only when the application registered the cookie session issuer.
        /// JWT applications send their credential explicitly, so there is nothing for a forged request to ride on.
        /// </summary>
        internal static TBuilder RequireTrustedOriginInCookieMode<TBuilder>(this TBuilder builder, IEndpointRouteBuilder endpoints)
            where TBuilder : IEndpointConventionBuilder {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(endpoints);
            if(endpoints.ServiceProvider.GetService<CookieSessionMarker>() != null)
                builder.RequireTrustedOrigin();
            return builder;
        }
    }
}
