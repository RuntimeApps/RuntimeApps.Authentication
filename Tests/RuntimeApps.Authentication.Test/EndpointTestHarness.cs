using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.DependencyInjection;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json.Nodes;

namespace RuntimeApps.Authentication.Test {
    /// <summary>Maps endpoints on a route builder backed by a real service provider and runs requests through their delegates.</summary>
    internal sealed class EndpointTestHarness: IDisposable {
        private readonly RouteBuilder _routes;

        private EndpointTestHarness(IServiceProvider services) {
            Services = services;
            _routes = new RouteBuilder(services);
        }

        /// <summary>Opts the application into ASP.NET Core rate limiting through the public API, as a developer would.</summary>
        public static void UseAspNetCoreRateLimiting(IServiceCollection services) =>
            new RuntimeAppsAuthenticationBuilder<IdentityUser<int>, IdentityRole<int>, int>(new AuthenticationBuilder(services)).UseAspNetCoreRateLimiting();

        public IServiceProvider Services { get; }

        public IEndpointRouteBuilder Routes => _routes;

        public static EndpointTestHarness Create(Action<IServiceCollection> configure, Action<IEndpointRouteBuilder> map) {
            var services = new ServiceCollection();
            services.AddLogging().AddProblemDetails();
            configure(services);
            var harness = new EndpointTestHarness(services.BuildServiceProvider());
            map(harness.Routes);
            return harness;
        }

        /// <summary>The single endpoint mapped at <paramref name="route"/> (leading slash ignored).</summary>
        public RouteEndpoint Endpoint(string route) => _routes.DataSources
            .SelectMany(source => source.Endpoints).OfType<RouteEndpoint>()
            .Single(endpoint => string.Equals(endpoint.RoutePattern.RawText?.TrimStart('/'), route, StringComparison.Ordinal));

        public async Task<(int Status, string Body, IHeaderDictionary Headers)> Send(string route,
                                                                                     string json,
                                                                                     string address = "10.0.0.1",
                                                                                     string userId = null,
                                                                                     string method = "POST",
                                                                                     Dictionary<string, string> routeValues = null) {
            var context = new DefaultHttpContext { RequestServices = Services };
            context.Request.Method = method;
            foreach(var (key, value) in routeValues ?? [])
                context.Request.RouteValues[key] = value;
            context.Request.ContentType = "application/json";
            var bytes = Encoding.UTF8.GetBytes(json);
            context.Request.Body = new MemoryStream(bytes);
            context.Request.ContentLength = bytes.Length;
            context.Features.Set<IHttpRequestBodyDetectionFeature>(new BodyDetectionFeature());
            context.Connection.RemoteIpAddress = IPAddress.Parse(address);
            if(userId != null)
                context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, userId)], "test"));
            await using var response = new MemoryStream();
            context.Response.Body = response;

            await Endpoint(route).RequestDelegate!(context);

            response.Position = 0;
            return (context.Response.StatusCode, WithoutTraceId(await new StreamReader(response).ReadToEndAsync()), context.Response.Headers);
        }

        public void Dispose() => (Services as IDisposable)?.Dispose();

        /// <summary>Problem details carry a per-request <c>traceId</c>; remove it so identical answers compare equal.</summary>
        private static string WithoutTraceId(string body) {
            try {
                if(JsonNode.Parse(body) is JsonObject json) {
                    json.Remove("traceId");
                    return json.ToJsonString();
                }
            }
            catch(System.Text.Json.JsonException) {
                // Not JSON: compare it as it is.
            }
            return body;
        }

        private sealed class BodyDetectionFeature: IHttpRequestBodyDetectionFeature {
            public bool CanHaveBody => true;
        }

        private sealed class RouteBuilder(IServiceProvider services): IEndpointRouteBuilder {
            public IServiceProvider ServiceProvider { get; } = services;
            public ICollection<EndpointDataSource> DataSources { get; } = new List<EndpointDataSource>();
            public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
        }
    }
}
