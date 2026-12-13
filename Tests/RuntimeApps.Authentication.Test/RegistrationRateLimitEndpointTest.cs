using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.Endpoints.Registration;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Services;
using RuntimeApps.Authentication.Features.Registration.Contracts;
using RuntimeApps.Authentication.Features.Registration.Models;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
using System.Net;

namespace RuntimeApps.Authentication.Test {
    public sealed class RegistrationRateLimitEndpointTest {
        private const string RegisterBody = "{\"UserInfo\":{},\"Password\":\"Passw0rd!\"}";
        private const string VerifyBody = "{\"VerificationHandle\":\"handle-1\",\"Code\":\"123456\"}";
        private const string ResendBody = "{\"VerificationHandle\":\"handle-1\"}";

        public static TheoryData<string, string, string> Endpoints => new() {
            { "register", RegisterBody, AuthenticationRateLimitPolicies.Register },
            { "register/verify", VerifyBody, AuthenticationRateLimitPolicies.VerifyRegistration },
            { "register/resend", ResendBody, AuthenticationRateLimitPolicies.ResendRegistration },
        };

        [Theory]
        [MemberData(nameof(Endpoints))]
        public async Task WithoutALimiter_NothingIsThrottled(string route, string body, string _1) {
            using var host = CreateHost(out var registration);

            for(var i = 0; i < 25; i++)
                Assert.Equal(StatusCodes.Status400BadRequest, (await host.Send(route, body)).Status);

            Assert.Equal(25, registration.Invocations.Count);
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public async Task WhenTheLimiterRejects_AnswersWith429AndRetryAfter_AndDoesNoWork(string route, string body, string _1) {
            var limiter = new Mock<IAuthenticationRateLimiter>();
            limiter.Setup(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()))
                .Returns(new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Rejected(TimeSpan.FromSeconds(12))));
            using var host = CreateHost(out var registration, services => services.AddSingleton(limiter.Object));

            var response = await host.Send(route, body);

            Assert.Equal(StatusCodes.Status429TooManyRequests, response.Status);
            Assert.Equal("12", response.Headers.RetryAfter.ToString());
            Assert.Contains("too_many_requests", response.Body);
            Assert.Empty(registration.Invocations);
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public async Task EachEndpoint_CountsItsOwnPolicyWithTheClientAddress(string route, string body, string policy) {
            var limiter = new Mock<IAuthenticationRateLimiter>();
            limiter.Setup(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()))
                .Returns(new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Allowed));
            using var host = CreateHost(out _, services => services.AddSingleton(limiter.Object));

            await host.Send(route, body, "10.1.2.3");

            var expectedSubject = route == "register" ? null : "handle-1";
            limiter.Verify(l => l.AcquireAsync(
                It.Is<AuthenticationRateLimitRequest>(r => r.Policy == policy && r.Subject == expectedSubject &&
                    Equals(r.ClientAddress, IPAddress.Parse("10.1.2.3"))),
                It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task WithTheDefaultLimits_RegisterIsThrottledPerClientAddress() {
            using var host = CreateHost(out _, services => services.AddSingleton<IAuthenticationRateLimiter>(
                new InProcessAuthenticationRateLimiter(Options.Create(new AuthenticationRateLimitOptions()))));

            for(var i = 0; i < 5; i++)
                Assert.Equal(StatusCodes.Status400BadRequest, (await host.Send("register", RegisterBody, "10.0.0.1")).Status);

            Assert.Equal(StatusCodes.Status429TooManyRequests, (await host.Send("register", RegisterBody, "10.0.0.1")).Status);
            Assert.Equal(StatusCodes.Status400BadRequest, (await host.Send("register", RegisterBody, "10.0.0.2")).Status);
        }

        [Fact]
        public async Task VerifyGuessing_CanBeLimitedPerVerificationHandle_AcrossAddresses() {
            var options = new AuthenticationRateLimitOptions();
            var verify = options.Policies[AuthenticationRateLimitPolicies.VerifyRegistration];
            verify.ClientPermitLimit = 0;
            verify.SubjectPermitLimit = 3;
            using var host = CreateHost(out _, services => services.AddSingleton<IAuthenticationRateLimiter>(
                new InProcessAuthenticationRateLimiter(Options.Create(options))));

            for(var i = 1; i <= 3; i++)
                Assert.Equal(StatusCodes.Status400BadRequest, (await host.Send("register/verify", VerifyBody, $"10.0.0.{i}")).Status);

            Assert.Equal(StatusCodes.Status429TooManyRequests, (await host.Send("register/verify", VerifyBody, "10.0.0.99")).Status);
            Assert.Equal(StatusCodes.Status400BadRequest,
                (await host.Send("register/verify", "{\"VerificationHandle\":\"other\",\"Code\":\"1\"}", "10.0.0.99")).Status);
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public void EachEndpoint_DeclaresTooManyRequests(string route, string _1, string _2) {
            using var host = CreateHost(out _);

            var statuses = host.Endpoint(route).Metadata.GetOrderedMetadata<IProducesResponseTypeMetadata>().Select(m => m.StatusCode);

            Assert.Contains(StatusCodes.Status429TooManyRequests, statuses);
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public void EachEndpoint_IsTaggedForAspNetCoreRateLimiting_OnlyWhenTheApplicationOptedIn(string route, string _1, string policy) {
            using var optedIn = CreateHost(out _, services => EndpointTestHarness.UseAspNetCoreRateLimiting(services));
            using var optedOut = CreateHost(out _);

            Assert.Equal(policy, optedIn.Endpoint(route).Metadata.GetMetadata<EnableRateLimitingAttribute>()?.PolicyName);
            Assert.Null(optedOut.Endpoint(route).Metadata.GetMetadata<EnableRateLimitingAttribute>());
        }

        private static EndpointTestHarness CreateHost(out Mock<IRegistrationService<IdentityUser<int>, int>> registration, Action<IServiceCollection> configure = null) {
            var service = new Mock<IRegistrationService<IdentityUser<int>, int>>();
            var failure = new Result<RegistrationVerificationResponse>(ResultCode.BadRequest, Result.CreateErrors("Rejected", "rejected"));
            service.Setup(s => s.RegisterAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<CancellationToken>())).ReturnsAsync(failure);
            service.Setup(s => s.ResendAsync(It.IsAny<string>(), It.IsAny<CancellationToken>())).ReturnsAsync(failure);
            service.Setup(s => s.VerifyAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result<IdentityUser<int>, Token>(ResultCode.BadRequest, Result.CreateErrors("Rejected", "rejected")));
            registration = service;
            return EndpointTestHarness.Create(services => {
                services.AddSingleton(service.Object);
                services.AddSingleton(Mock.Of<IUserAccountService<IdentityUser<int>>>());
                services.AddSingleton(Mock.Of<IUserMapper<IdentityUser<int>, TestUserDto>>());
                services.AddSingleton(Mock.Of<IVerificationWorkflowService<IdentityUser<int>, int>>());
                services.AddSingleton(Mock.Of<IVerificationRequestStore<int>>());
                services.AddSingleton(Mock.Of<IVerificationSender<IdentityUser<int>, int>>());
                configure?.Invoke(services);
            }, routes => {
                routes.MapRegistrationApi<IdentityUser<int>, TestUserDto, int>();
                routes.MapVerificationApi<IdentityUser<int>, TestUserDto, int>();
            });
        }

        public sealed class TestUserDto { }
    }
}
