using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.Authentication;
using RuntimeApps.Authentication.Endpoints.Users;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
using System.Net;
using System.Text;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// In cookie mode the library's login and state-changing endpoints require a trusted Origin; anonymous GET endpoints and
    /// JWT applications are untouched.
    /// </summary>
    public sealed class TrustedOriginEndpointTest {
        private const string OwnOrigin = "https://api.example.test";
        private const string TrustedOrigin = "https://app.example.test";
        private const string EvilOrigin = "https://evil.example";
        private const string LoginBody = "{\"UserName\":\"alice\",\"Password\":\"password\"}";

        [Fact]
        public async Task Login_InCookieMode_FromAnUntrustedOrigin_Answers403_AndDoesNoWork() {
            using var host = CreateHost(cookieMode: true);

            var response = await Invoke(host, host.Find("POST", "login"), "POST", EvilOrigin, LoginBody);

            Assert.Equal(StatusCodes.Status403Forbidden, response.Status);
            Assert.Contains("forbidden_origin", response.Body);
            host.Account.Verify(s => s.LoginAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task Login_InCookieMode_WithoutOrigin_Answers403() {
            using var host = CreateHost(cookieMode: true);

            var response = await Invoke(host, host.Find("POST", "login"), "POST", null, LoginBody);

            Assert.Equal(StatusCodes.Status403Forbidden, response.Status);
            host.Account.Verify(s => s.LoginAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Theory]
        [InlineData(OwnOrigin)]
        [InlineData(TrustedOrigin)]
        public async Task Login_InCookieMode_FromTheApplicationsOwnOrAConfiguredOrigin_ReachesTheHandler(string origin) {
            using var host = CreateHost(cookieMode: true, options => options.TrustedOrigins.Add(TrustedOrigin));

            var response = await Invoke(host, host.Find("POST", "login"), "POST", origin, LoginBody);

            // The handler answered: the mocked account service rejects the credentials.
            Assert.Equal(StatusCodes.Status401Unauthorized, response.Status);
            host.Account.Verify(s => s.LoginAsync("alice", "password", It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task Login_InJwtMode_IgnoresTheOrigin() {
            using var host = CreateHost(cookieMode: false);

            var response = await Invoke(host, host.Find("POST", "login"), "POST", EvilOrigin, LoginBody);

            Assert.Equal(StatusCodes.Status401Unauthorized, response.Status);
            host.Account.Verify(s => s.LoginAsync("alice", "password", It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task AssigningARole_WithoutABody_FromAnUntrustedOrigin_Answers403_AndDoesNoWork() {
            using var host = CreateHost(cookieMode: true);

            var response = await Invoke(host, host.Find("POST", "{userId}/Role/{roleName}"), "POST", EvilOrigin, routeValues: true);

            Assert.Equal(StatusCodes.Status403Forbidden, response.Status);
            host.Users.Verify(m => m.FindByIdAsync(It.IsAny<string>()), Times.Never);
        }

        [Fact]
        public async Task RemovingARole_FromAnUntrustedOrigin_Answers403_AndDoesNoWork() {
            using var host = CreateHost(cookieMode: true);

            var response = await Invoke(host, host.Find("DELETE", "{userId}/Role/{roleName}"), "DELETE", EvilOrigin, routeValues: true);

            Assert.Equal(StatusCodes.Status403Forbidden, response.Status);
            host.Users.Verify(m => m.FindByIdAsync(It.IsAny<string>()), Times.Never);
        }

        [Fact]
        public async Task AssigningARole_FromTheApplicationsOwnOrigin_ReachesTheHandler() {
            using var host = CreateHost(cookieMode: true);

            var response = await Invoke(host, host.Find("POST", "{userId}/Role/{roleName}"), "POST", OwnOrigin, routeValues: true);

            // The handler answered: the mocked user manager finds no such user.
            Assert.Equal(StatusCodes.Status404NotFound, response.Status);
            host.Users.Verify(m => m.FindByIdAsync("1"), Times.Once);
        }

        [Fact]
        public async Task AssigningARole_InJwtMode_IgnoresTheOrigin() {
            using var host = CreateHost(cookieMode: false);

            var response = await Invoke(host, host.Find("POST", "{userId}/Role/{roleName}"), "POST", EvilOrigin, routeValues: true);

            Assert.Equal(StatusCodes.Status404NotFound, response.Status);
        }

        [Fact]
        public async Task ReadingRoles_IsASafeMethod_AndIsNotFilteredByOrigin() {
            using var host = CreateHost(cookieMode: true);

            var response = await Invoke(host, host.Find("GET", "{userId}/Role"), "GET", EvilOrigin, routeValues: true);

            Assert.Equal(StatusCodes.Status404NotFound, response.Status);
            host.Users.Verify(m => m.FindByIdAsync("1"), Times.Once);
        }

        private static Host CreateHost(bool cookieMode, Action<CookieSessionOptions> configureCookie = null) {
            var account = new Mock<IUserAccountService<IdentityUser<int>>>();
            account.Setup(s => s.LoginAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result<IdentityUser<int>, Token>(ResultCode.BadRequest, Result.CreateErrors("AuthenticationFailed", "failed")));
            var users = new Mock<IUserManager<IdentityUser<int>>>();

            var services = new ServiceCollection();
            services.AddLogging().AddProblemDetails();
            services.AddSingleton(account.Object);
            services.AddSingleton(users.Object);
            services.AddSingleton(Mock.Of<IUserRoleManager<IdentityUser<int>>>());
            services.AddSingleton(Mock.Of<IRoleManager<IdentityRole<int>>>());
            services.AddSingleton(Mock.Of<IUserMapper<IdentityUser<int>, TestUserDto>>());
            if(cookieMode) {
                new RuntimeAppsAuthenticationBuilder<IdentityUser<int>, IdentityRole<int>, int>(new AuthenticationBuilder(services))
                    .AddCookieAuthenticationSessionIssuer(configureCookie);
            }

            var host = new Host(services.BuildServiceProvider(), account, users);
            host.Routes.MapAuthenticationApi<IdentityUser<int>, TestUserDto, int>();
            host.Routes.MapUserRoleGetApi<IdentityUser<int>>();
            host.Routes.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>();
            return host;
        }

        private static async Task<(int Status, string Body)> Invoke(Host host,
                                                                    RouteEndpoint endpoint,
                                                                    string method,
                                                                    string origin,
                                                                    string json = null,
                                                                    bool routeValues = false) {
            var context = new DefaultHttpContext { RequestServices = host.Services };
            context.Request.Method = method;
            context.Request.Scheme = "https";
            context.Request.Host = new HostString("api.example.test");
            context.Connection.RemoteIpAddress = IPAddress.Loopback;
            if(origin != null)
                context.Request.Headers.Origin = origin;
            if(json != null) {
                var bytes = Encoding.UTF8.GetBytes(json);
                context.Request.ContentType = "application/json";
                context.Request.Body = new MemoryStream(bytes);
                context.Request.ContentLength = bytes.Length;
                context.Features.Set<IHttpRequestBodyDetectionFeature>(new BodyDetectionFeature());
            }
            if(routeValues) {
                context.Request.RouteValues["userId"] = "1";
                context.Request.RouteValues["roleName"] = "Admin";
            }
            context.SetEndpoint(endpoint);
            await using var response = new MemoryStream();
            context.Response.Body = response;

            await endpoint.RequestDelegate!(context);

            response.Position = 0;
            return (context.Response.StatusCode, await new StreamReader(response).ReadToEndAsync());
        }

        public sealed class TestUserDto { }

        private sealed class BodyDetectionFeature: IHttpRequestBodyDetectionFeature {
            public bool CanHaveBody => true;
        }

        private sealed class Host(IServiceProvider services, Mock<IUserAccountService<IdentityUser<int>>> account, Mock<IUserManager<IdentityUser<int>>> users): IDisposable {
            public IServiceProvider Services { get; } = services;
            public Mock<IUserAccountService<IdentityUser<int>>> Account { get; } = account;
            public Mock<IUserManager<IdentityUser<int>>> Users { get; } = users;
            public RouteBuilder Routes { get; } = new(services);

            public RouteEndpoint Find(string method, string route) => Routes.DataSources
                .SelectMany(source => source.Endpoints).OfType<RouteEndpoint>()
                .Single(endpoint => string.Equals(endpoint.RoutePattern.RawText?.TrimStart('/'), route, StringComparison.Ordinal) &&
                    endpoint.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods.Contains(method) == true);

            public void Dispose() => (Services as IDisposable)?.Dispose();
        }

        private sealed class RouteBuilder(IServiceProvider services): IEndpointRouteBuilder {
            public IServiceProvider ServiceProvider { get; } = services;
            public ICollection<EndpointDataSource> DataSources { get; } = new List<EndpointDataSource>();
            public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
        }
    }
}
