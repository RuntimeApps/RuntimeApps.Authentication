using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.Endpoints.Authentication;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Services;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace RuntimeApps.Authentication.Test {
    public sealed class LoginRateLimitEndpointTest {
        private const string AliceBody = "{\"UserName\":\"alice\",\"Password\":\"password\"}";

        [Fact]
        public async Task WithoutALimiter_LoginIsNeverThrottled() {
            using var host = CreateHost();

            for(var i = 0; i < 25; i++)
                Assert.Equal(StatusCodes.Status401Unauthorized, (await Send(host, AliceBody)).Status);

            host.Account.Verify(s => s.LoginAsync("alice", "password", It.IsAny<CancellationToken>()), Times.Exactly(25));
        }

        [Fact]
        public async Task WhenTheLimiterRejects_LoginAnswers429WithRetryAfterAndDoesNoWork() {
            var limiter = new Mock<IAuthenticationRateLimiter>();
            limiter.Setup(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()))
                .Returns(new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Rejected(TimeSpan.FromSeconds(30))));
            using var host = CreateHost(services => services.AddSingleton(limiter.Object));

            var known = await Send(host, AliceBody);
            var unknown = await Send(host, "{\"UserName\":\"ghost\",\"Password\":\"password\"}");

            Assert.Equal(StatusCodes.Status429TooManyRequests, known.Status);
            Assert.Equal("30", known.Headers.RetryAfter.ToString());
            Assert.Contains("too_many_requests", known.Body);
            // Throttling cannot tell an existing account from a missing one.
            Assert.Equal(known.Status, unknown.Status);
            Assert.Equal(known.Body, unknown.Body);
            Assert.DoesNotContain("alice", known.Body);
            host.Account.Verify(s => s.LoginAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task LoginCountsTheLoginPolicyWithTheUserNameAndTheClientAddress() {
            var limiter = new Mock<IAuthenticationRateLimiter>();
            limiter.Setup(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()))
                .Returns(new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Allowed));
            using var host = CreateHost(services => services.AddSingleton(limiter.Object));

            await Send(host, AliceBody, "10.1.2.3");

            limiter.Verify(l => l.AcquireAsync(
                It.Is<AuthenticationRateLimitRequest>(r => r.Policy == AuthenticationRateLimitPolicies.Login &&
                    r.Subject == "alice" && Equals(r.ClientAddress, IPAddress.Parse("10.1.2.3"))),
                It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task ABlankUserName_IsStillCountedForTheClient_AndThenRejectedAsInvalid() {
            var limiter = new Mock<IAuthenticationRateLimiter>();
            limiter.Setup(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()))
                .Returns(new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Allowed));
            using var host = CreateHost(services => services.AddSingleton(limiter.Object));

            var response = await Send(host, "{\"UserName\":\"  \",\"Password\":\"password\"}");

            Assert.Equal(StatusCodes.Status400BadRequest, response.Status);
            Assert.Contains("InvalidLogin", response.Body);
            limiter.Verify(l => l.AcquireAsync(
                It.Is<AuthenticationRateLimitRequest>(r => r.Policy == AuthenticationRateLimitPolicies.Login && string.IsNullOrWhiteSpace(r.Subject)),
                It.IsAny<CancellationToken>()), Times.Once);
            host.Account.Verify(s => s.LoginAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task WithTheDefaultLimits_OneAccountFromOneAddressIsThrottled_ButOtherCallersAreNot() {
            using var host = CreateHost(services => services.AddSingleton<IAuthenticationRateLimiter>(
                new InProcessAuthenticationRateLimiter(Options.Create(new AuthenticationRateLimitOptions()))));
            const string bobBody = "{\"UserName\":\"bob\",\"Password\":\"password\"}";

            for(var i = 0; i < 5; i++)
                Assert.Equal(StatusCodes.Status401Unauthorized, (await Send(host, AliceBody, "10.0.0.1")).Status);

            var throttled = await Send(host, AliceBody, "10.0.0.1");
            Assert.Equal(StatusCodes.Status429TooManyRequests, throttled.Status);
            Assert.True(int.Parse(throttled.Headers.RetryAfter.ToString()) >= 1);

            Assert.Equal(StatusCodes.Status401Unauthorized, (await Send(host, AliceBody, "10.0.0.2")).Status);
            Assert.Equal(StatusCodes.Status401Unauthorized, (await Send(host, bobBody, "10.0.0.1")).Status);
            host.Account.Verify(s => s.LoginAsync("alice", "password", It.IsAny<CancellationToken>()), Times.Exactly(6));
        }

        [Fact]
        public async Task AccountCeiling_ThrottlesGuessingSpreadAcrossAddresses() {
            var options = new AuthenticationRateLimitOptions();
            var login = options.Policies[AuthenticationRateLimitPolicies.Login];
            login.ClientPermitLimit = 0;
            login.SubjectClientPermitLimit = 0;
            login.SubjectPermitLimit = 4;
            using var host = CreateHost(services => services.AddSingleton<IAuthenticationRateLimiter>(
                new InProcessAuthenticationRateLimiter(Options.Create(options))));

            for(var i = 1; i <= 4; i++)
                Assert.Equal(StatusCodes.Status401Unauthorized, (await Send(host, AliceBody, $"10.0.0.{i}")).Status);

            Assert.Equal(StatusCodes.Status429TooManyRequests, (await Send(host, AliceBody, "10.0.0.99")).Status);
        }

        [Fact]
        public async Task EveryCredentialFailure_LooksTheSame() {
            using var host = CreateHost();
            host.Account.Setup(s => s.LoginAsync("locked", It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(Failure("LockedOut", "private lockout detail"));
            host.Account.Setup(s => s.LoginAsync("ghost", It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(Failure("UserNotFound", "private lookup detail"));

            var wrongPassword = await Send(host, AliceBody);
            var locked = await Send(host, "{\"UserName\":\"locked\",\"Password\":\"password\"}");
            var ghost = await Send(host, "{\"UserName\":\"ghost\",\"Password\":\"password\"}");

            Assert.Equal(StatusCodes.Status401Unauthorized, wrongPassword.Status);
            Assert.Equal(wrongPassword.Status, locked.Status);
            Assert.Equal(wrongPassword.Status, ghost.Status);
            Assert.Equal(wrongPassword.Body, locked.Body);
            Assert.Equal(wrongPassword.Body, ghost.Body);
            Assert.DoesNotContain("private", wrongPassword.Body);
            Assert.DoesNotContain("lock", wrongPassword.Body, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void Login_DeclaresTooManyRequests() {
            using var host = CreateHost();

            var statuses = host.Login.Metadata.GetOrderedMetadata<IProducesResponseTypeMetadata>().Select(m => m.StatusCode).ToArray();

            Assert.Contains(StatusCodes.Status429TooManyRequests, statuses);
            Assert.Contains(StatusCodes.Status401Unauthorized, statuses);
        }

        [Fact]
        public void Login_IsTaggedForAspNetCoreRateLimiting_OnlyWhenTheApplicationOptedIn() {
            using var optedIn = CreateHost(services => EndpointTestHarness.UseAspNetCoreRateLimiting(services));
            using var optedOut = CreateHost();

            Assert.Equal(AuthenticationRateLimitPolicies.Login, optedIn.Login.Metadata.GetMetadata<EnableRateLimitingAttribute>()?.PolicyName);
            Assert.Null(optedOut.Login.Metadata.GetMetadata<EnableRateLimitingAttribute>());
        }

        private static Result<IdentityUser<int>, Token> Failure(string code, string description = "failed") =>
            new(ResultCode.BadRequest, Result.CreateErrors(code, description));

        private static Host CreateHost(Action<IServiceCollection> configure = null) {
            var account = new Mock<IUserAccountService<IdentityUser<int>>>();
            account.Setup(s => s.LoginAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(Failure("AuthenticationFailed"));
            var services = new ServiceCollection();
            services.AddLogging().AddProblemDetails();
            services.AddSingleton(account.Object);
            services.AddSingleton(Mock.Of<IUserMapper<IdentityUser<int>, TestUserDto>>());
            configure?.Invoke(services);
            var host = new Host(services.BuildServiceProvider(), account);
            host.Routes.MapAuthenticationApi<IdentityUser<int>, TestUserDto, int>();
            return host;
        }

        private static async Task<(int Status, string Body, IHeaderDictionary Headers)> Send(Host host, string json, string address = "10.0.0.1") {
            var context = new DefaultHttpContext { RequestServices = host.Services };
            context.Request.Method = "POST";
            context.Request.ContentType = "application/json";
            var bytes = Encoding.UTF8.GetBytes(json);
            context.Request.Body = new MemoryStream(bytes);
            context.Request.ContentLength = bytes.Length;
            context.Features.Set<IHttpRequestBodyDetectionFeature>(new BodyDetectionFeature());
            context.Connection.RemoteIpAddress = IPAddress.Parse(address);
            await using var response = new MemoryStream();
            context.Response.Body = response;

            await host.Login.RequestDelegate!(context);

            response.Position = 0;
            return (context.Response.StatusCode, WithoutTraceId(await new StreamReader(response).ReadToEndAsync()), context.Response.Headers);
        }

        /// <summary>
        /// Problem details carry a per-request <c>traceId</c>. It is the only thing that may differ between two answers that
        /// must look the same, so it is removed before bodies are compared.
        /// </summary>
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

        public sealed class TestUserDto { }

        private sealed class BodyDetectionFeature: IHttpRequestBodyDetectionFeature {
            public bool CanHaveBody => true;
        }

        private sealed class Host(IServiceProvider services, Mock<IUserAccountService<IdentityUser<int>>> account): IDisposable {
            public IServiceProvider Services { get; } = services;
            public Mock<IUserAccountService<IdentityUser<int>>> Account { get; } = account;
            public RouteBuilder Routes { get; } = new(services);
            public RouteEndpoint Login => Routes.DataSources.SelectMany(source => source.Endpoints).OfType<RouteEndpoint>().Single();
            public void Dispose() => (Services as IDisposable)?.Dispose();
        }

        private sealed class RouteBuilder(IServiceProvider services): IEndpointRouteBuilder {
            public IServiceProvider ServiceProvider { get; } = services;
            public ICollection<EndpointDataSource> DataSources { get; } = new List<EndpointDataSource>();
            public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
        }
    }
}
