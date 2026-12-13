using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.Endpoints.EmailChange;
using RuntimeApps.Authentication.Features.EmailChange.Contracts;
using RuntimeApps.Authentication.Features.EmailChange.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Services;
using RuntimeApps.Authentication.Features.Reauthentication.Models;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
using System.Net;
using TestUser = Microsoft.AspNetCore.Identity.IdentityUser<int>;

namespace RuntimeApps.Authentication.Test {
    public sealed class EmailChangeEndpointTest {
        private const string StartBody = "{\"NewEmail\":\"new@example.com\",\"CurrentPassword\":\"pw\"}";
        private const string VerifyBody = "{\"VerificationHandle\":\"handle-1\",\"Code\":\"123456\"}";
        private const string ResendBody = "{\"VerificationHandle\":\"handle-1\"}";

        public static TheoryData<string, string, string, string> Endpoints => new() {
            { "email/change", StartBody, AuthenticationRateLimitPolicies.EmailChange, "7" },
            { "email/change/verify", VerifyBody, AuthenticationRateLimitPolicies.VerifyEmailChange, "handle-1" },
            { "email/change/resend", ResendBody, AuthenticationRateLimitPolicies.ResendEmailChange, "handle-1" },
        };

        private static readonly TestUser Signed = new() {
            Id = 7,
            Email = "old@example.com"
        };

        [Fact]
        public async Task Start_Returns202WithTheHandle_AndPassesTheProofAlong() {
            using var host = CreateHost(out var service, out _);

            var response = await host.Send("email/change", StartBody, userId: "7");

            Assert.Equal(StatusCodes.Status202Accepted, response.Status);
            Assert.Contains("handle-1", response.Body);
            service.Verify(s => s.StartAsync(Signed, "new@example.com",
                It.Is<ReauthenticationModel>(m => m.CurrentPassword == "pw"), It.IsAny<CancellationToken>()), Times.Once);
        }

        [Theory]
        [InlineData(ResultCode.BadRequest, StatusCodes.Status400BadRequest)]
        [InlineData(ResultCode.Forbidden, StatusCodes.Status403Forbidden)]
        [InlineData(ResultCode.Locked, StatusCodes.Status423Locked)]
        public async Task Start_MapsServiceFailuresToTheirStatusCodes(ResultCode code, int status) {
            using var host = CreateHost(out var service, out _);
            service.Setup(s => s.StartAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<ReauthenticationModel>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result<EmailChangeVerificationResponse>(code, Result.CreateErrors("Rejected", "rejected")));

            var response = await host.Send("email/change", StartBody, userId: "7");

            Assert.Equal(status, response.Status);
            Assert.DoesNotContain("handle-1", response.Body);
        }

        [Fact]
        public async Task Verify_Returns200_AndFailuresAre400() {
            using var host = CreateHost(out var service, out _);

            Assert.Equal(StatusCodes.Status200OK, (await host.Send("email/change/verify", VerifyBody, userId: "7")).Status);
            service.Verify(s => s.VerifyAsync(Signed, "handle-1", "123456", It.IsAny<CancellationToken>()), Times.Once);

            service.Setup(s => s.VerifyAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result(ResultCode.BadRequest, Result.CreateErrors("InvalidEmailChange", "invalid")));
            var failed = await host.Send("email/change/verify", VerifyBody, userId: "7");

            Assert.Equal(StatusCodes.Status400BadRequest, failed.Status);
            // The public error contract collapses non-whitelisted codes to a generic "request" error: no reason is revealed.
            Assert.Contains("\"request\"", failed.Body);
            Assert.DoesNotContain("InvalidEmailChange", failed.Body);
        }

        [Fact]
        public async Task Resend_Returns202() {
            using var host = CreateHost(out _, out _);

            Assert.Equal(StatusCodes.Status202Accepted, (await host.Send("email/change/resend", ResendBody, userId: "7")).Status);
        }

        [Theory]
        [InlineData("email/change", StartBody)]
        [InlineData("email/change/verify", VerifyBody)]
        public async Task WhenTheUserNoLongerExists_StartAndVerifyAnswer401_AndDoNoWork(string route, string body) {
            using var host = CreateHost(out var service, out var users);
            users.Setup(u => u.GetUserAsync(It.IsAny<System.Security.Claims.ClaimsPrincipal>())).ReturnsAsync((TestUser)null);

            var response = await host.Send(route, body, userId: "7");

            Assert.Equal(StatusCodes.Status401Unauthorized, response.Status);
            Assert.Empty(service.Invocations);
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public async Task WhenTheLimiterRejects_AnswersWith429AndRetryAfter_AndDoesNoWork(string route,
                                                                                          string body,
                                                                                          string _1,
                                                                                          string _2) {
            var limiter = new Mock<IAuthenticationRateLimiter>();
            limiter.Setup(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()))
                .Returns(new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Rejected(TimeSpan.FromSeconds(9))));
            using var host = CreateHost(out var service, out _, services => services.AddSingleton(limiter.Object));

            var response = await host.Send(route, body, userId: "7");

            Assert.Equal(StatusCodes.Status429TooManyRequests, response.Status);
            Assert.Equal("9", response.Headers.RetryAfter.ToString());
            Assert.Empty(service.Invocations);
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public async Task EachEndpoint_CountsItsOwnPolicyWithItsSubject(string route,
                                                                        string body,
                                                                        string policy,
                                                                        string subject) {
            var limiter = new Mock<IAuthenticationRateLimiter>();
            limiter.Setup(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()))
                .Returns(new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Allowed));
            using var host = CreateHost(out _, out _, services => services.AddSingleton(limiter.Object));

            await host.Send(route, body, "10.1.2.3", "7");

            limiter.Verify(l => l.AcquireAsync(
                It.Is<AuthenticationRateLimitRequest>(r => r.Policy == policy && r.Subject == subject &&
                    Equals(r.ClientAddress, IPAddress.Parse("10.1.2.3"))),
                It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task WithTheDefaultLimits_CodeGuessingIsStoppedPerHandle_AcrossClientAddresses() {
            var options = new AuthenticationRateLimitOptions();
            var verify = options.Policies[AuthenticationRateLimitPolicies.VerifyEmailChange];
            verify.ClientPermitLimit = 0;
            verify.SubjectPermitLimit = 3;
            using var host = CreateHost(out var service, out _, services => services.AddSingleton<IAuthenticationRateLimiter>(
                new InProcessAuthenticationRateLimiter(Options.Create(options))));

            for(var i = 1; i <= 3; i++)
                Assert.Equal(StatusCodes.Status200OK, (await host.Send("email/change/verify", VerifyBody, $"10.0.0.{i}", "7")).Status);

            Assert.Equal(StatusCodes.Status429TooManyRequests, (await host.Send("email/change/verify", VerifyBody, "10.0.0.99", "7")).Status);
            service.Verify(s => s.VerifyAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Exactly(3));
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public void EachEndpoint_RequiresAnAuthenticatedUser_AndDeclaresTooManyRequests(string route,
                                                                                        string _1,
                                                                                        string _2,
                                                                                        string _3) {
            using var host = CreateHost(out _, out _);
            var metadata = host.Endpoint(route).Metadata;

            Assert.NotEmpty(metadata.GetOrderedMetadata<IAuthorizeData>());
            Assert.Contains(StatusCodes.Status429TooManyRequests, metadata.GetOrderedMetadata<IProducesResponseTypeMetadata>().Select(m => m.StatusCode));
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public void EachEndpoint_IsTaggedForAspNetCoreRateLimiting_OnlyWhenTheApplicationOptedIn(string route,
                                                                                                 string _1,
                                                                                                 string policy,
                                                                                                 string _2) {
            using var optedIn = CreateHost(out _, out _, services => EndpointTestHarness.UseAspNetCoreRateLimiting(services));
            using var optedOut = CreateHost(out _, out _);

            Assert.Equal(policy, optedIn.Endpoint(route).Metadata.GetMetadata<EnableRateLimitingAttribute>()?.PolicyName);
            Assert.Null(optedOut.Endpoint(route).Metadata.GetMetadata<EnableRateLimitingAttribute>());
        }

        [Fact]
        public void Mapping_WithoutTheEmailChangeServices_FailsAtStartupWithAClearMessage() {
            var error = Assert.Throws<InvalidOperationException>(() => {
                using var host = EndpointTestHarness.Create(_ => { }, routes => routes.MapUpdateEmailApi<TestUser, int>());
            });

            Assert.Contains("AddEmailChange", error.Message);
        }

        private static EndpointTestHarness CreateHost(out Mock<IEmailChangeService<TestUser>> email, out Mock<IUserManager<TestUser>> users, Action<IServiceCollection> configure = null) {
            var service = new Mock<IEmailChangeService<TestUser>>();
            var accepted = new Result<EmailChangeVerificationResponse>(new EmailChangeVerificationResponse {
                VerificationHandle = "handle-1",
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10)
            });
            service.Setup(s => s.StartAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<ReauthenticationModel>(), It.IsAny<CancellationToken>())).ReturnsAsync(accepted);
            service.Setup(s => s.ResendAsync(It.IsAny<string>(), It.IsAny<CancellationToken>())).ReturnsAsync(accepted);
            service.Setup(s => s.VerifyAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>())).ReturnsAsync(new Result());
            var userManager = new Mock<IUserManager<TestUser>>();
            userManager.Setup(u => u.GetUserAsync(It.IsAny<System.Security.Claims.ClaimsPrincipal>())).ReturnsAsync(Signed);
            email = service;
            users = userManager;
            return EndpointTestHarness.Create(services => {
                services.AddSingleton(service.Object);
                services.AddSingleton(userManager.Object);
                services.AddSingleton(Mock.Of<IVerificationRequestStore<int>>());
                services.AddSingleton(Mock.Of<IVerificationSender<TestUser, int>>());
                configure?.Invoke(services);
            }, routes => routes.MapUpdateEmailApi<TestUser, int>());
        }
    }
}
