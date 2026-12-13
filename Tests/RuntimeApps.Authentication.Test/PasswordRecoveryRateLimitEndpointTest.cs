using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.Endpoints.Password;
using RuntimeApps.Authentication.Features.PasswordRecovery.Contracts;
using RuntimeApps.Authentication.Features.PasswordRecovery.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Services;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
using System.Net;

namespace RuntimeApps.Authentication.Test {
    public sealed class PasswordRecoveryRateLimitEndpointTest {
        private const string ForgotBody = "{\"Email\":\"alice@example.com\"}";
        private const string ResetBody = "{\"VerificationHandle\":\"handle-1\",\"Credential\":\"123456\",\"NewPassword\":\"Passw0rd!\"}";

        public static TheoryData<string, string, string, string> Endpoints => new() {
            { "forgot-password", ForgotBody, AuthenticationRateLimitPolicies.ForgotPassword, "alice@example.com" },
            { "reset-password", ResetBody, AuthenticationRateLimitPolicies.ResetPassword, "handle-1" },
        };

        [Fact]
        public async Task WithoutALimiter_NothingIsThrottled() {
            using var host = CreateHost(out var service);

            for(var i = 0; i < 25; i++) {
                Assert.Equal(StatusCodes.Status200OK, (await host.Send("forgot-password", ForgotBody)).Status);
                Assert.Equal(StatusCodes.Status400BadRequest, (await host.Send("reset-password", ResetBody)).Status);
            }

            service.Verify(s => s.RequestAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Exactly(25));
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public async Task WhenTheLimiterRejects_AnswersWith429AndRetryAfter_AndDoesNoWork(string route,
                                                                                          string body,
                                                                                          string _1,
                                                                                          string _2) {
            var limiter = new Mock<IAuthenticationRateLimiter>();
            limiter.Setup(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()))
                .Returns(new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Rejected(TimeSpan.FromSeconds(7))));
            using var host = CreateHost(out var service, services => services.AddSingleton(limiter.Object));

            var response = await host.Send(route, body);

            Assert.Equal(StatusCodes.Status429TooManyRequests, response.Status);
            Assert.Equal("7", response.Headers.RetryAfter.ToString());
            Assert.Contains("too_many_requests", response.Body);
            Assert.DoesNotContain("alice", response.Body);
            Assert.Empty(service.Invocations);
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public async Task EachEndpoint_CountsItsOwnPolicyWithTheSubjectAndClientAddress(string route,
                                                                                        string body,
                                                                                        string policy,
                                                                                        string subject) {
            var limiter = new Mock<IAuthenticationRateLimiter>();
            limiter.Setup(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()))
                .Returns(new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Allowed));
            using var host = CreateHost(out _, services => services.AddSingleton(limiter.Object));

            await host.Send(route, body, "10.1.2.3");

            limiter.Verify(l => l.AcquireAsync(
                It.Is<AuthenticationRateLimitRequest>(r => r.Policy == policy && r.Subject == subject &&
                    Equals(r.ClientAddress, IPAddress.Parse("10.1.2.3"))),
                It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task WithTheDefaultLimits_ForgotPasswordIsThrottledPerClient_AndTheAnswerDoesNotRevealTheAccount() {
            using var host = CreateHost(out _, services => services.AddSingleton<IAuthenticationRateLimiter>(
                new InProcessAuthenticationRateLimiter(Options.Create(new AuthenticationRateLimitOptions()))));

            for(var i = 0; i < 5; i++)
                Assert.Equal(StatusCodes.Status200OK, (await host.Send("forgot-password", ForgotBody, "10.0.0.1")).Status);

            var known = await host.Send("forgot-password", ForgotBody, "10.0.0.1");
            var unknown = await host.Send("forgot-password", "{\"Email\":\"nobody@example.com\"}", "10.0.0.1");

            Assert.Equal(StatusCodes.Status429TooManyRequests, known.Status);
            Assert.Equal(known.Status, unknown.Status);
            Assert.Equal(known.Body, unknown.Body);
            Assert.Equal(StatusCodes.Status200OK, (await host.Send("forgot-password", ForgotBody, "10.0.0.2")).Status);
        }

        [Fact]
        public async Task ResetGuessing_CanBeLimitedPerVerificationHandle_AcrossAddresses() {
            var options = new AuthenticationRateLimitOptions();
            var reset = options.Policies[AuthenticationRateLimitPolicies.ResetPassword];
            reset.ClientPermitLimit = 0;
            reset.SubjectPermitLimit = 3;
            using var host = CreateHost(out _, services => services.AddSingleton<IAuthenticationRateLimiter>(
                new InProcessAuthenticationRateLimiter(Options.Create(options))));

            for(var i = 1; i <= 3; i++)
                Assert.Equal(StatusCodes.Status400BadRequest, (await host.Send("reset-password", ResetBody, $"10.0.0.{i}")).Status);

            Assert.Equal(StatusCodes.Status429TooManyRequests, (await host.Send("reset-password", ResetBody, "10.0.0.99")).Status);
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public void EachEndpoint_DeclaresTooManyRequests(string route,
                                                         string _1,
                                                         string _2,
                                                         string _3) {
            using var host = CreateHost(out _);

            var statuses = host.Endpoint(route).Metadata.GetOrderedMetadata<IProducesResponseTypeMetadata>().Select(m => m.StatusCode);

            Assert.Contains(StatusCodes.Status429TooManyRequests, statuses);
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public void EachEndpoint_IsTaggedForAspNetCoreRateLimiting_OnlyWhenTheApplicationOptedIn(string route,
                                                                                                 string _1,
                                                                                                 string policy,
                                                                                                 string _2) {
            using var optedIn = CreateHost(out _, services => EndpointTestHarness.UseAspNetCoreRateLimiting(services));
            using var optedOut = CreateHost(out _);

            Assert.Equal(policy, optedIn.Endpoint(route).Metadata.GetMetadata<EnableRateLimitingAttribute>()?.PolicyName);
            Assert.Null(optedOut.Endpoint(route).Metadata.GetMetadata<EnableRateLimitingAttribute>());
        }

        private static EndpointTestHarness CreateHost(out Mock<IForgotPasswordService<IdentityUser<int>, int>> forgot, Action<IServiceCollection> configure = null) {
            var service = new Mock<IForgotPasswordService<IdentityUser<int>, int>>();
            service.Setup(s => s.RequestAsync(It.IsAny<string>(), It.IsAny<CancellationToken>())).ReturnsAsync(new ForgotPasswordResponse());
            service.Setup(s => s.ResetAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result(ResultCode.BadRequest, Result.CreateErrors("Rejected", "rejected")));
            forgot = service;
            return EndpointTestHarness.Create(services => {
                services.AddSingleton(service.Object);
                services.AddSingleton(Mock.Of<IForgotPasswordVerificationWorkflow<IdentityUser<int>, int>>());
                services.AddSingleton(Mock.Of<IVerificationRequestStore<int>>());
                services.AddSingleton(Mock.Of<IVerificationSender<IdentityUser<int>, int>>());
                services.AddSingleton(Mock.Of<IUserManager<IdentityUser<int>>>());
                services.AddSingleton(new Mock<UserManager<IdentityUser<int>>>(
                    Mock.Of<IUserStore<IdentityUser<int>>>(), null, null, null, null, null, null, null, null).Object);
                configure?.Invoke(services);
            }, routes => routes.MapPasswordRecoveryApi<IdentityUser<int>, int>());
        }
    }
}
