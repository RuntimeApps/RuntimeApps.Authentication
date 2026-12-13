using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.Endpoints.Account;
using RuntimeApps.Authentication.Endpoints.Authentication;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Services;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
using System.Net;

namespace RuntimeApps.Authentication.Test {
    /// <summary>Throttling of login/external, password/change and logins/link.</summary>
    public sealed class AccountThrottlingEndpointTest {
        private const string ExternalBody = "{\"Provider\":\"google\",\"Token\":\"provider-token\"}";
        private const string ChangeBody = "{\"CurrentPassword\":\"old\",\"NewPassword\":\"Passw0rd!\"}";
        private const string LinkBody = "{\"Provider\":\"google\",\"Token\":\"provider-token\"}";

        // route, body, policy, expected subject, signed in?
        public static TheoryData<string, string, string, string, bool> Endpoints => new() {
            { "login/external", ExternalBody, AuthenticationRateLimitPolicies.ExternalLogin, null, false },
            { "password/change", ChangeBody, AuthenticationRateLimitPolicies.ChangePassword, "42", true },
            { "logins/link", LinkBody, AuthenticationRateLimitPolicies.LinkExternalLogin, "42", true },
        };

        [Theory]
        [MemberData(nameof(Endpoints))]
        public async Task WhenTheLimiterRejects_AnswersWith429AndRetryAfter_AndDoesNoWork(string route,
                                                                                          string body,
                                                                                          string _1,
                                                                                          string _2,
                                                                                          bool signedIn) {
            var limiter = new Mock<IAuthenticationRateLimiter>();
            limiter.Setup(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()))
                .Returns(new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Rejected(TimeSpan.FromSeconds(9))));
            using var host = CreateHost(out var mocks, services => services.AddSingleton(limiter.Object));

            var response = await host.Send(route, body, userId: signedIn ? "42" : null);

            Assert.Equal(StatusCodes.Status429TooManyRequests, response.Status);
            Assert.Equal("9", response.Headers.RetryAfter.ToString());
            Assert.Contains("too_many_requests", response.Body);
            Assert.Empty(mocks.Account.Invocations);
            Assert.Empty(mocks.Users.Invocations);
            Assert.Empty(mocks.Passwords.Invocations);
            Assert.Empty(mocks.Links.Invocations);
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public async Task EachEndpoint_CountsItsOwnPolicyWithTheAccountIdAndClientAddress(string route,
                                                                                          string body,
                                                                                          string policy,
                                                                                          string subject,
                                                                                          bool signedIn) {
            var limiter = new Mock<IAuthenticationRateLimiter>();
            limiter.Setup(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()))
                .Returns(new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Allowed));
            using var host = CreateHost(out _, services => services.AddSingleton(limiter.Object));

            await host.Send(route, body, "10.1.2.3", signedIn ? "42" : null);

            limiter.Verify(l => l.AcquireAsync(
                It.Is<AuthenticationRateLimitRequest>(r => r.Policy == policy && r.Subject == subject &&
                    Equals(r.ClientAddress, IPAddress.Parse("10.1.2.3"))),
                It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task WithoutALimiter_NothingIsThrottled() {
            using var host = CreateHost(out var mocks);

            for(var i = 0; i < 25; i++) {
                Assert.Equal(StatusCodes.Status401Unauthorized, (await host.Send("login/external", ExternalBody)).Status);
                Assert.Equal(StatusCodes.Status401Unauthorized, (await host.Send("password/change", ChangeBody, userId: "42")).Status);
            }

            mocks.Account.Verify(s => s.ExternalLoginAsync("google", "provider-token", It.IsAny<CancellationToken>()), Times.Exactly(25));
        }

        [Fact]
        public async Task WithTheDefaultLimits_PasswordGuessingOnOneAccountIsThrottled_ButOtherAccountsAreNot() {
            using var host = CreateHost(out _, services => services.AddSingleton<IAuthenticationRateLimiter>(
                new InProcessAuthenticationRateLimiter(Options.Create(new AuthenticationRateLimitOptions()))));

            for(var i = 1; i <= 10; i++)
                Assert.Equal(StatusCodes.Status401Unauthorized, (await host.Send("password/change", ChangeBody, $"10.0.0.{i}", "42")).Status);

            // The account is over its limit even from a new address.
            Assert.Equal(StatusCodes.Status429TooManyRequests, (await host.Send("password/change", ChangeBody, "10.0.1.1", "42")).Status);
            Assert.Equal(StatusCodes.Status401Unauthorized, (await host.Send("password/change", ChangeBody, "10.0.1.1", "43")).Status);
        }

        [Fact]
        public async Task WithTheDefaultLimits_ExternalLoginIsThrottledPerClientAddress() {
            using var host = CreateHost(out _, services => services.AddSingleton<IAuthenticationRateLimiter>(
                new InProcessAuthenticationRateLimiter(Options.Create(new AuthenticationRateLimitOptions()))));

            for(var i = 0; i < 20; i++)
                Assert.Equal(StatusCodes.Status401Unauthorized, (await host.Send("login/external", ExternalBody, "10.0.0.1")).Status);

            Assert.Equal(StatusCodes.Status429TooManyRequests, (await host.Send("login/external", ExternalBody, "10.0.0.1")).Status);
            Assert.Equal(StatusCodes.Status401Unauthorized, (await host.Send("login/external", ExternalBody, "10.0.0.2")).Status);
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public void EachEndpoint_DeclaresTooManyRequests(string route,
                                                         string _1,
                                                         string _2,
                                                         string _3,
                                                         bool _4) {
            using var host = CreateHost(out _);

            var statuses = host.Endpoint(route).Metadata.GetOrderedMetadata<IProducesResponseTypeMetadata>().Select(m => m.StatusCode);

            Assert.Contains(StatusCodes.Status429TooManyRequests, statuses);
        }

        [Theory]
        [MemberData(nameof(Endpoints))]
        public void EachEndpoint_IsTaggedForAspNetCoreRateLimiting_OnlyWhenTheApplicationOptedIn(string route,
                                                                                                 string _1,
                                                                                                 string policy,
                                                                                                 string _2,
                                                                                                 bool _3) {
            using var optedIn = CreateHost(out _, services => EndpointTestHarness.UseAspNetCoreRateLimiting(services));
            using var optedOut = CreateHost(out _);

            Assert.Equal(policy, optedIn.Endpoint(route).Metadata.GetMetadata<EnableRateLimitingAttribute>()?.PolicyName);
            Assert.Null(optedOut.Endpoint(route).Metadata.GetMetadata<EnableRateLimitingAttribute>());
        }

        private sealed record Mocks(Mock<IUserAccountService<IdentityUser<int>>> Account,
                                    Mock<IUserManager<IdentityUser<int>>> Users,
                                    Mock<IUserPasswordManager<IdentityUser<int>>> Passwords,
                                    Mock<IExternalLoginService<IdentityUser<int>>> Links);

        private static EndpointTestHarness CreateHost(out Mocks mocks, Action<IServiceCollection> configure = null) {
            var account = new Mock<IUserAccountService<IdentityUser<int>>>();
            account.Setup(s => s.ExternalLoginAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result<IdentityUser<int>, Token>(ResultCode.BadRequest, Result.CreateErrors("ExternalFailed", "private detail")));
            // No signed-in user resolves, so an unthrottled account endpoint answers 401.
            var users = new Mock<IUserManager<IdentityUser<int>>>();
            var passwords = new Mock<IUserPasswordManager<IdentityUser<int>>>();
            var links = new Mock<IExternalLoginService<IdentityUser<int>>>();
            mocks = new Mocks(account, users, passwords, links);
            return EndpointTestHarness.Create(services => {
                services.AddSingleton(account.Object);
                services.AddSingleton(users.Object);
                services.AddSingleton(passwords.Object);
                services.AddSingleton(links.Object);
                services.AddSingleton(Mock.Of<IUserMapper<IdentityUser<int>, TestUserDto>>());
                services.AddSingleton(Mock.Of<IExternalLoginProvider<IdentityUser<int>>>());
                configure?.Invoke(services);
            }, routes => {
                routes.MapAuthenticationApi<IdentityUser<int>, TestUserDto, int>();
                routes.MapAccountManagementApi<IdentityUser<int>, TestUserDto, int>();
            });
        }

        public sealed class TestUserDto { }
    }
}
