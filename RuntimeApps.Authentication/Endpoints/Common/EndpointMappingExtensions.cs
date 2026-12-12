using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.Security;

namespace RuntimeApps.Authentication.Endpoints.Common {
    internal static class EndpointMappingExtensions {
        /// <summary>Fails at mapping time, naming every service of <paramref name="services"/> that is not registered.</summary>
        internal static void RequireServices(
            this IEndpointRouteBuilder endpoints,
            string feature,
            params Type[] services) {
            var availability = endpoints.ServiceProvider.GetService<IServiceProviderIsService>();
            var missing = availability == null ? services : services.Where(service => !availability.IsService(service)).ToArray();
            if(missing.Length > 0)
                throw new InvalidOperationException($"{feature} endpoints require these registered services: {string.Join(", ", missing.Select(service => service.Name))}.");
        }

        /// <summary>Anonymous endpoints that start a session, so cookie mode requires a trusted <c>Origin</c>.</summary>
        internal static RouteGroupBuilder MapSignInGroup(this IEndpointRouteBuilder endpoints) =>
            endpoints.MapGroup("").AllowAnonymous().RequireTrustedOriginInCookieMode(endpoints);

        /// <summary>Endpoints of the signed-in account.</summary>
        internal static RouteGroupBuilder MapSignedInGroup(this IEndpointRouteBuilder endpoints) =>
            endpoints.MapGroup("").RequireAuthorization().RequireTrustedOriginInCookieMode(endpoints);
    }
}
