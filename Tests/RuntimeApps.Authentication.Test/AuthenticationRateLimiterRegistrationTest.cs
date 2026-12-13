using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.Features.RateLimiting.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Services;
using System.Net;

namespace RuntimeApps.Authentication.Test {
    public class AuthenticationRateLimiterRegistrationTest {
        [Fact]
        public void WithoutRegistration_NoLimiterExists() {
            var services = Services();
            Builder(services);
            using var provider = services.BuildServiceProvider();

            Assert.Null(provider.GetService<IAuthenticationRateLimiter>());
        }

        [Fact]
        public async Task AddAuthenticationRateLimiter_RegistersTheInProcessLimiterAsASingleton() {
            var services = Services();
            Builder(services).AddAuthenticationRateLimiter();
            await using var provider = services.BuildServiceProvider();

            var limiter = provider.GetRequiredService<IAuthenticationRateLimiter>();

            Assert.IsType<InProcessAuthenticationRateLimiter>(limiter);
            Assert.Same(limiter, provider.GetRequiredService<IAuthenticationRateLimiter>());
        }

        [Fact]
        public async Task AddAuthenticationRateLimiter_AppliesConfiguredLimits() {
            var services = Services();
            Builder(services).AddAuthenticationRateLimiter(o => o.Policies[AuthenticationRateLimitPolicies.Login].ClientPermitLimit = 2);
            await using var provider = services.BuildServiceProvider();
            var limiter = provider.GetRequiredService<IAuthenticationRateLimiter>();
            var token = TestContext.Current.CancellationToken;
            var request = new AuthenticationRateLimitRequest(AuthenticationRateLimitPolicies.Login, IPAddress.Parse("10.0.0.1"));

            Assert.True((await limiter.AcquireAsync(request, token)).IsAllowed);
            Assert.True((await limiter.AcquireAsync(request, token)).IsAllowed);
            Assert.False((await limiter.AcquireAsync(request, token)).IsAllowed);
        }

        [Fact]
        public async Task AddAuthenticationRateLimiter_BindsLimitsFromConfiguration() {
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string> {
                ["Authentication:RateLimiting:Policies:auth-login:ClientPermitLimit"] = "1",
                ["Authentication:RateLimiting:Policies:auth-login:SubjectClientPermitLimit"] = "0",
                ["Authentication:RateLimiting:Policies:auth-login:SubjectPermitLimit"] = "0",
            }).Build();
            var services = Services();
            Builder(services).AddAuthenticationRateLimiter(configuration);
            await using var provider = services.BuildServiceProvider();
            var limiter = provider.GetRequiredService<IAuthenticationRateLimiter>();
            var token = TestContext.Current.CancellationToken;
            var request = new AuthenticationRateLimitRequest(AuthenticationRateLimitPolicies.Login, IPAddress.Parse("10.0.0.1"));

            Assert.True((await limiter.AcquireAsync(request, token)).IsAllowed);
            Assert.False((await limiter.AcquireAsync(request, token)).IsAllowed);
        }

        [Fact]
        public void AddAuthenticationRateLimiter_KeepsACustomLimiterRegisteredBeforeIt() {
            var services = Services();
            var custom = Mock.Of<IAuthenticationRateLimiter>();
            services.AddSingleton(custom);
            Builder(services).AddAuthenticationRateLimiter();
            using var provider = services.BuildServiceProvider();

            Assert.Same(custom, provider.GetRequiredService<IAuthenticationRateLimiter>());
        }

        [Fact]
        public void ACustomLimiterRegisteredAfterIt_Wins() {
            var services = Services();
            Builder(services).AddAuthenticationRateLimiter();
            var custom = Mock.Of<IAuthenticationRateLimiter>();
            services.AddSingleton(custom);
            using var provider = services.BuildServiceProvider();

            Assert.Same(custom, provider.GetRequiredService<IAuthenticationRateLimiter>());
        }

        [Fact]
        public void InvalidOptions_FailWithTheSettingInTheMessage() {
            var services = Services();
            Builder(services).AddAuthenticationRateLimiter(o => o.Policies[AuthenticationRateLimitPolicies.Login].ClientPermitLimit = -5);
            using var provider = services.BuildServiceProvider();

            var failure = Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IOptions<AuthenticationRateLimitOptions>>().Value);

            Assert.Contains(AuthenticationRateLimitPolicies.Login, failure.Message);
            Assert.Contains(nameof(AuthenticationRateLimitPolicyOptions.ClientPermitLimit), failure.Message);
        }

        [Fact]
        public void CallingTwice_RegistersOneValidatorAndOneLimiter() {
            var services = Services();
            Builder(services).AddAuthenticationRateLimiter().AddAuthenticationRateLimiter();

            Assert.Single(services, d => d.ServiceType == typeof(IAuthenticationRateLimiter));
            Assert.Single(services, d => d.ServiceType == typeof(IValidateOptions<AuthenticationRateLimitOptions>));
        }

        [Fact]
        public void UseAspNetCoreRateLimiting_IsIdempotentAndRegistersNoLimiter() {
            var services = Services();
            Builder(services).UseAspNetCoreRateLimiting().UseAspNetCoreRateLimiting();
            using var provider = services.BuildServiceProvider();

            // The tag itself is checked through the endpoints in the endpoint tests.
            Assert.Null(provider.GetService<IAuthenticationRateLimiter>());
        }

        [Fact]
        public void BothRoutes_CanBeCombined() {
            var services = Services();
            Builder(services).AddAuthenticationRateLimiter().UseAspNetCoreRateLimiting();
            using var provider = services.BuildServiceProvider();

            Assert.NotNull(provider.GetService<IAuthenticationRateLimiter>());
        }

        [Fact]
        public void NullArguments_AreRejected() {
            var builder = Builder(Services());

            Assert.Throws<ArgumentNullException>(() => builder.AddAuthenticationRateLimiter((IConfiguration)null));
            Assert.Throws<ArgumentNullException>(() => RateLimitingBuilderExtensions.AddAuthenticationRateLimiter<IdentityUser, IdentityRole, string>(null));
            Assert.Throws<ArgumentNullException>(() => RateLimitingBuilderExtensions.UseAspNetCoreRateLimiting<IdentityUser, IdentityRole, string>(null));
        }

        private static ServiceCollection Services() {
            var services = new ServiceCollection();
            services.AddSingleton<IUserStore<IdentityUser>>(Mock.Of<IUserStore<IdentityUser>>());
            services.AddSingleton<IRoleStore<IdentityRole>>(Mock.Of<IRoleStore<IdentityRole>>());
            return services;
        }

        private static RuntimeAppsAuthenticationBuilder<IdentityUser, IdentityRole, string> Builder(IServiceCollection services) =>
            services.AddAuthentication().AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>();
    }
}
