using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.EF.DependencyInjection;
using RuntimeApps.Authentication.EF.Features.TwoFactor.Configurations;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Models;
using RuntimeApps.Authentication.Features.TwoFactor.Services;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Test {
    /// <summary>The whole two-factor service graph resolved from a real container with real Identity and EF stores.</summary>
    public class TwoFactorServiceGraphTest {
        private static async Task<(ServiceProvider Provider, SqliteConnection Connection)> BuildAsync(Action<IServiceCollection> beforeTwoFactor = null, Action<RuntimeAppsAuthenticationBuilder<IdentityUser<int>, IdentityRole<int>, int>> afterTwoFactor = null) {
            var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync(TestContext.Current.CancellationToken);
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddDbContext<GraphDbContext>(o => o.UseSqlite(connection));
            services.AddScoped(_ => Mock.Of<IAuthenticationSessionIssuer<IdentityUser<int>>>());
            beforeTwoFactor?.Invoke(services);
            var builder = services.AddAuthentication()
                .AddRuntimeAppsAuthentication<IdentityUser<int>, IdentityRole<int>, int>()
                .AddEfStores<GraphDbContext, IdentityUser<int>, IdentityRole<int>, int>()
                .AddTwoFactor(o => o.Issuer = "Acme");
            afterTwoFactor?.Invoke(builder);
            services.AddTwoFactorChallengeStore<GraphDbContext, int>();
            return (services.BuildServiceProvider(new ServiceProviderOptions {
                ValidateScopes = true,
                ValidateOnBuild = false
            }), connection);
        }

        [Fact]
        public async Task EveryTwoFactorService_ResolvesWithItsDependencies() {
            var (provider, connection) = await BuildAsync();
            await using var _ = provider;
            await using var __ = connection;
            using var scope = provider.CreateScope();
            var sp = scope.ServiceProvider;

            Assert.IsType<TwoFactorLoginService<IdentityUser<int>, int>>(sp.GetRequiredService<ITwoFactorLoginService<IdentityUser<int>>>());
            Assert.IsType<TwoFactorManagementService<IdentityUser<int>, int>>(sp.GetRequiredService<ITwoFactorManagementService<IdentityUser<int>>>());
            Assert.NotNull(sp.GetRequiredService<TwoFactorReauthenticator<IdentityUser<int>>>());
            Assert.NotNull(sp.GetRequiredService<ITwoFactorCleanupService<int>>());
            // Throttling is opt-in: AddTwoFactor must not register a limiter on the developer's behalf.
            Assert.Null(sp.GetService<RuntimeApps.Authentication.Features.RateLimiting.Contracts.IAuthenticationRateLimiter>());
            Assert.Contains(sp.GetServices<ITwoFactorMethod<IdentityUser<int>>>(), m => m.Name == "authenticator");
        }

        [Fact]
        public async Task ManagementService_EndToEnd_StatusReflectsTheRealStores() {
            var (provider, connection) = await BuildAsync();
            await using var _ = provider;
            await using var __ = connection;
            using var scope = provider.CreateScope();
            var sp = scope.ServiceProvider;
            await sp.GetRequiredService<GraphDbContext>().Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
            var users = sp.GetRequiredService<UserManager<IdentityUser<int>>>();
            var user = new IdentityUser<int> {
                UserName = "alice",
                Email = "alice@example.com",
                EmailConfirmed = true
            };
            Assert.True((await users.CreateAsync(user, "Passw0rd!x")).Succeeded);

            var status = await sp.GetRequiredService<ITwoFactorManagementService<IdentityUser<int>>>().GetStatusAsync(user, TestContext.Current.CancellationToken);

            Assert.False(status.Enabled);
            Assert.Equal(new TwoFactorMethodStatus("authenticator", false, false), Assert.Single(status.Methods));
        }

        [Fact]
        public async Task AdminReset_EndToEnd_TurnsTwoFactorOffAndRotatesTheAuthenticatorKey() {
            var (provider, connection) = await BuildAsync();
            await using var _ = provider;
            await using var __ = connection;
            using var scope = provider.CreateScope();
            var sp = scope.ServiceProvider;
            await sp.GetRequiredService<GraphDbContext>().Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
            var users = sp.GetRequiredService<UserManager<IdentityUser<int>>>();
            var user = new IdentityUser<int> {
                UserName = "alice",
                Email = "alice@example.com",
                EmailConfirmed = true
            };
            Assert.True((await users.CreateAsync(user, "Passw0rd!x")).Succeeded);
            Assert.True((await users.ResetAuthenticatorKeyAsync(user)).Succeeded);
            Assert.True((await users.SetTwoFactorEnabledAsync(user, true)).Succeeded);
            var keyBefore = await users.GetAuthenticatorKeyAsync(user);

            var result = await sp.GetRequiredService<ITwoFactorManagementService<IdentityUser<int>>>().ResetAsync(user, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.False(await users.GetTwoFactorEnabledAsync(user));
            Assert.NotEqual(keyBefore, await users.GetAuthenticatorKeyAsync(user));
        }

        public sealed class GraphMailbox {
            public List<string> Codes { get; } = [];
        }

        public sealed class GraphEmailMethod(IUserTwoFactorManager<IdentityUser<int>> twoFactor,
                                             IUserTokenManager<IdentityUser<int>> tokens,
                                             UserManager<IdentityUser<int>> users,
                                             GraphMailbox mailbox): CodeDeliveryTwoFactorMethod<IdentityUser<int>>(twoFactor, tokens) {
            public override string Name => "email";
            public override string TokenProvider => TokenOptions.DefaultEmailProvider;
            protected override Task<bool> IsDestinationConfirmedAsync(IdentityUser<int> user, CancellationToken cancellationToken) => users.IsEmailConfirmedAsync(user);
            protected override Task DeliverAsync(IdentityUser<int> user, string code, CancellationToken cancellationToken) {
                mailbox.Codes.Add(code);
                return Task.CompletedTask;
            }
        }

        [Fact]
        public async Task EmailMethod_EndToEnd_WithRealIdentityTokenProviderAndStores() {
            var mailbox = new GraphMailbox();
            var (provider, connection) = await BuildAsync(
                services => services.AddSingleton(mailbox),
                builder => builder.AddTwoFactorMethod<GraphEmailMethod, EmailTokenProvider<IdentityUser<int>>>(TokenOptions.DefaultEmailProvider));
            await using var _ = provider;
            await using var __ = connection;
            using var scope = provider.CreateScope();
            var sp = scope.ServiceProvider;
            await sp.GetRequiredService<GraphDbContext>().Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
            var users = sp.GetRequiredService<UserManager<IdentityUser<int>>>();
            var user = new IdentityUser<int> {
                UserName = "alice",
                Email = "alice@example.com",
                EmailConfirmed = true
            };
            Assert.True((await users.CreateAsync(user, "Passw0rd!x")).Succeeded);
            var email = sp.GetServices<ITwoFactorMethod<IdentityUser<int>>>().Single(m => m.Name == "email");
            var ct = TestContext.Current.CancellationToken;

            // A confirmed address alone does not enroll the user, even with two-factor on.
            Assert.True((await users.SetTwoFactorEnabledAsync(user, true)).Succeeded);
            Assert.False(await email.IsEnrolledAsync(user, ct));
            Assert.True((await users.SetTwoFactorEnabledAsync(user, false)).Succeeded);

            Assert.True(await email.CanEnrollAsync(user, ct));
            await email.BeginEnrollmentAsync(user, ct);
            var enrollmentCode = Assert.Single(mailbox.Codes);
            Assert.False(await email.ConfirmEnrollmentAsync(user, "000000" == enrollmentCode ? "111111" : "000000", ct));
            Assert.True(await email.ConfirmEnrollmentAsync(user, enrollmentCode, ct));
            Assert.True((await users.SetTwoFactorEnabledAsync(user, true)).Succeeded);

            Assert.True(await email.IsEnrolledAsync(user, ct));
            await email.SendChallengeAsync(user, ct);
            var loginCode = mailbox.Codes.Last();
            Assert.True(await email.VerifyAsync(user, loginCode, ct));
            Assert.False(await email.VerifyAsync(user, loginCode == "000000" ? "111111" : "000000", ct));

            await email.ClearEnrollmentAsync(user, ct);
            Assert.False(await email.IsEnrolledAsync(user, ct));
            Assert.False(await email.VerifyAsync(user, loginCode, ct));
        }

        [Fact]
        public async Task DeveloperSuppliedManagementService_IsKept() {
            var custom = Mock.Of<ITwoFactorManagementService<IdentityUser<int>>>();
            var (provider, connection) = await BuildAsync(services => services.AddScoped(_ => custom));
            await using var _ = provider;
            await using var __ = connection;
            using var scope = provider.CreateScope();

            Assert.Same(custom, scope.ServiceProvider.GetRequiredService<ITwoFactorManagementService<IdentityUser<int>>>());
        }

        [Fact]
        public async Task CodeHasher_DefaultsToSha256_AndADeveloperSuppliedOneIsKept() {
            var (provider, connection) = await BuildAsync();
            await using(provider)
            await using(connection) {
                using var scope = provider.CreateScope();
                Assert.IsType<TwoFactorCodeHasher>(scope.ServiceProvider.GetRequiredService<ITwoFactorCodeHasher>());
            }

            var custom = Mock.Of<ITwoFactorCodeHasher>();
            var (customProvider, customConnection) = await BuildAsync(services => services.AddSingleton(custom));
            await using var _ = customProvider;
            await using var __ = customConnection;
            using var customScope = customProvider.CreateScope();
            Assert.Same(custom, customScope.ServiceProvider.GetRequiredService<ITwoFactorCodeHasher>());
        }

        private sealed class GraphDbContext(DbContextOptions<GraphDbContext> options)
            : IdentityDbContext<IdentityUser<int>, IdentityRole<int>, int>(options) {
            protected override void OnModelCreating(ModelBuilder builder) {
                base.OnModelCreating(builder);
                builder.AddTwoFactorChallengeEntity<int>();
            }
        }
    }
}
