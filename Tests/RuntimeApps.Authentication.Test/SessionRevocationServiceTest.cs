using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Moq;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.EF.DependencyInjection;
using RuntimeApps.Authentication.Features.RefreshTokens.Contracts;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Features.SessionRevocation.Services;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Test {
    public class SessionRevocationServiceTest {
        private readonly IdentityUser _user = new() {
            Id = "user-1",
            UserName = "alice"
        };
        private readonly Mock<IUserSecurityStampManager<IdentityUser>> _stamp = new();
        private readonly Mock<IRefreshTokenService<string>> _refresh = new();
        private readonly List<string> _calls = [];

        public SessionRevocationServiceTest() {
            _stamp.Setup(s => s.UpdateSecurityStampAsync(_user)).Callback(() => _calls.Add("stamp")).ReturnsAsync(IdentityResult.Success);
            _refresh.Setup(r => r.RevokeAllAsync("user-1", It.IsAny<CancellationToken>())).Callback(() => _calls.Add("refresh")).ReturnsAsync(2);
        }

        private SessionRevocationService<IdentityUser, string> Create(bool withRefresh = true) =>
            new(_stamp.Object, withRefresh ? _refresh.Object : null);

        private static CancellationToken Token => TestContext.Current.CancellationToken;

        [Fact]
        public async Task RevokeAllSessions_RevokesRefreshTokens_ThenRotatesTheStamp() {
            await Create().RevokeAllSessionsAsync(_user, "test", Token);

            Assert.Equal(["refresh", "stamp"], _calls);
        }

        [Fact]
        public async Task RevokeAllSessions_WithoutRefreshTokens_StillRotatesTheStamp() {
            await Create(withRefresh: false).RevokeAllSessionsAsync(_user, "test", Token);

            Assert.Equal(["stamp"], _calls);
        }

        [Fact]
        public async Task InvalidateAccessTokens_RotatesTheStampAndKeepsRefreshSessions() {
            await Create().InvalidateAccessTokensAsync(_user, "test", Token);

            Assert.Equal(["stamp"], _calls);
            _refresh.Verify(r => r.RevokeAllAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task RevokeAllSessions_KeepsRevokingWhenTheCallerTokenIsNotCancelled_AndCompletesWithNone() {
            await Create().RevokeAllSessionsAsync(_user, "test", CancellationToken.None);

            _refresh.Verify(r => r.RevokeAllAsync("user-1", CancellationToken.None), Times.Once);
        }

        [Fact]
        public async Task AFailedStampRotation_Throws_WithoutLeakingIdentityErrors() {
            _stamp.Setup(s => s.UpdateSecurityStampAsync(_user))
                .ReturnsAsync(IdentityResult.Failed(new IdentityError {
                    Code = "ConcurrencyFailure",
                    Description = "secret-detail"
                }));

            var error = await Assert.ThrowsAsync<InvalidOperationException>(() => Create().RevokeAllSessionsAsync(_user, "test", Token));

            Assert.DoesNotContain("secret-detail", error.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("ConcurrencyFailure", error.Message, StringComparison.Ordinal);
        }

        [Fact]
        public async Task ACancelledToken_Throws_AndNothingIsRevoked() {
            using var cts = new CancellationTokenSource();
            await cts.CancelAsync();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Create().RevokeAllSessionsAsync(_user, "test", cts.Token));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Create().InvalidateAccessTokensAsync(_user, "test", cts.Token));

            Assert.Empty(_calls);
        }

        [Fact]
        public async Task ANullUser_Throws() {
            await Assert.ThrowsAsync<ArgumentNullException>(() => Create().RevokeAllSessionsAsync(null, "test", Token));
            await Assert.ThrowsAsync<ArgumentNullException>(() => Create().InvalidateAccessTokensAsync(null, "test", Token));
        }

        // The tests below use the real Identity manager and EF stores. They pin which operations rotate the stamp,
        // because the session behavior documented for this library depends on it.
        private sealed class IdentityHost: IAsyncDisposable {
            private readonly SqliteConnection _connection;
            public ServiceProvider Provider { get; }
            public IServiceScope Scope { get; }

            private IdentityHost(SqliteConnection connection, ServiceProvider provider) {
                _connection = connection;
                Provider = provider;
                Scope = provider.CreateScope();
            }

            public static async Task<IdentityHost> CreateAsync() {
                var connection = new SqliteConnection("Data Source=:memory:");
                await connection.OpenAsync(TestContext.Current.CancellationToken);
                var services = new ServiceCollection();
                services.AddLogging();
                services.AddDbContext<EfIdentityIntegrationTest.StringKeyDbContext>(options => options.UseSqlite(connection));
                services.AddAuthentication()
                    .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
                    .AddEfStores<EfIdentityIntegrationTest.StringKeyDbContext, IdentityUser, IdentityRole, string>();
                var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
                foreach(var hosted in provider.GetServices<IHostedService>())
                    await hosted.StartAsync(TestContext.Current.CancellationToken);
                var host = new IdentityHost(connection, provider);
                await host.Scope.ServiceProvider.GetRequiredService<EfIdentityIntegrationTest.StringKeyDbContext>()
                    .Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
                return host;
            }

            public async ValueTask DisposeAsync() {
                Scope.Dispose();
                await Provider.DisposeAsync();
                await _connection.DisposeAsync();
            }
        }

        private const string Password = "P@ssw0rd!Test1";

        [Fact]
        public async Task RealIdentity_ChangingThePassword_RotatesTheStamp_ButAddingARoleDoesNot() {
            await using var host = await IdentityHost.CreateAsync();
            var users = host.Scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
            var roles = host.Scope.ServiceProvider.GetRequiredService<IRoleManager<IdentityRole>>();
            var user = new IdentityUser { UserName = "alice" };
            Assert.True((await users.CreateAsync(user, Password)).Succeeded);
            Assert.True((await roles.CreateAsync(new IdentityRole("admin"))).Succeeded);
            var initial = await users.GetSecurityStampAsync(user);

            Assert.True((await users.AddToRoleAsync(user, "admin")).Succeeded);
            Assert.Equal(initial, await users.GetSecurityStampAsync(user));

            Assert.True((await users.ChangePasswordAsync(user, Password, "N3w-P@ssw0rd!Test2")).Succeeded);
            Assert.NotEqual(initial, await users.GetSecurityStampAsync(user));
        }

        [Fact]
        public async Task RealIdentity_TheRegisteredService_RotatesTheStamp_WithoutRefreshTokensConfigured() {
            await using var host = await IdentityHost.CreateAsync();
            var provider = host.Scope.ServiceProvider;
            var users = provider.GetRequiredService<UserManager<IdentityUser>>();
            var user = new IdentityUser { UserName = "bob" };
            Assert.True((await users.CreateAsync(user, Password)).Succeeded);
            var initial = await users.GetSecurityStampAsync(user);

            await provider.GetRequiredService<ISessionRevocationService<IdentityUser>>().RevokeAllSessionsAsync(user, "test", Token);

            Assert.NotEqual(initial, await users.GetSecurityStampAsync(user));
            Assert.NotEqual(initial, (await users.FindByIdAsync(user.Id)).SecurityStamp);
        }

        [Fact]
        public async Task RealIdentity_InvalidateAccessTokens_RotatesTheStamp() {
            await using var host = await IdentityHost.CreateAsync();
            var provider = host.Scope.ServiceProvider;
            var users = provider.GetRequiredService<UserManager<IdentityUser>>();
            var user = new IdentityUser { UserName = "carol" };
            Assert.True((await users.CreateAsync(user, Password)).Succeeded);
            var initial = await users.GetSecurityStampAsync(user);

            await provider.GetRequiredService<ISessionRevocationService<IdentityUser>>().InvalidateAccessTokensAsync(user, "test", Token);

            Assert.NotEqual(initial, await users.GetSecurityStampAsync(user));
        }
    }
}
