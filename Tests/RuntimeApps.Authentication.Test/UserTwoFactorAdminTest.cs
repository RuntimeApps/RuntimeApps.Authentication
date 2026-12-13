using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using RuntimeApps.Authentication.Endpoints.TwoFactor;
using RuntimeApps.Authentication.Endpoints.Users;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Services;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;

namespace RuntimeApps.Authentication.Test {
    public class UserTwoFactorAdminTest {
        private sealed class Fixture {
            public Mock<IUserTwoFactorManager<IdentityUser<int>>> TwoFactor { get; } = new();
            public Mock<ISessionRevocationService<IdentityUser<int>>> Tokens { get; } = new();
            public FakeTwoFactorMethod Authenticator { get; } = new("authenticator");
            public FakeTwoFactorMethod Other { get; } = new("email", deliveryBased: true);
            public List<string> Calls { get; } = [];
            public IdentityUser<int> User { get; } = new() {
                Id = 7,
                UserName = "alice"
            };

            public Fixture() {
                TwoFactor.Setup(m => m.SetTwoFactorEnabledAsync(It.IsAny<IdentityUser<int>>(), false))
                    .Callback(() => Calls.Add("flag-off")).ReturnsAsync(IdentityResult.Success);
                Authenticator.OnClear = () => Calls.Add("clear-authenticator");
                Other.OnClear = () => Calls.Add("clear-email");
                Tokens.Setup(t => t.RevokeAllSessionsAsync(User, It.IsAny<string>(), It.IsAny<CancellationToken>()))
                    .Callback(() => Calls.Add("revoke")).Returns(Task.CompletedTask);
            }

            public TwoFactorManagementService<IdentityUser<int>, int> Create(bool withRefreshTokens = true) {
                var services = new ServiceCollection();
                if(withRefreshTokens)
                    services.AddSingleton(Tokens.Object);
                var lockout = Mock.Of<IUserLockoutManager<IdentityUser<int>>>();
                var reauthenticator = new Mock<TwoFactorReauthenticator<IdentityUser<int>>>(
                    lockout, Mock.Of<IUserPasswordManager<IdentityUser<int>>>(), Mock.Of<ISignInManager<IdentityUser<int>>>(),
                    Mock.Of<IUserLoginManager<IdentityUser<int>>>(), Array.Empty<IExternalLoginProvider<IdentityUser<int>>>());
                return new TwoFactorManagementService<IdentityUser<int>, int>([Authenticator, Other], TwoFactor.Object, lockout,
                    reauthenticator.Object, Mock.Of<ITwoFactorChallengeStore<int>>(),
                    Microsoft.Extensions.Options.Options.Create(new RuntimeApps.Authentication.Features.TwoFactor.Models.TwoFactorOptions { Issuer = "Acme" }),
                    TimeProvider.System, new TwoFactorCodeHasher(), services.BuildServiceProvider().GetService<ISessionRevocationService<IdentityUser<int>>>());
            }
        }

        [Fact]
        public async Task Reset_TurnsTwoFactorOff_ClearsEveryMethod_ThenRevokesRefreshTokens_InThatOrder() {
            var f = new Fixture();

            var result = await f.Create().ResetAsync(f.User, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal(["flag-off", "clear-authenticator", "clear-email", "revoke"], f.Calls);
        }

        [Fact]
        public async Task Reset_WithoutRefreshTokenFeature_StillSucceeds() {
            var f = new Fixture();

            var result = await f.Create(withRefreshTokens: false).ResetAsync(f.User, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal(["flag-off", "clear-authenticator", "clear-email"], f.Calls);
        }

        [Fact]
        public async Task Reset_WhenTwoFactorWasNeverEnabled_IsIdempotentAndStillClearsEnrollment() {
            var f = new Fixture();
            var service = f.Create();

            Assert.True((await service.ResetAsync(f.User, TestContext.Current.CancellationToken)).Succeeded);
            Assert.True((await service.ResetAsync(f.User, TestContext.Current.CancellationToken)).Succeeded);

            Assert.Equal(2, f.Authenticator.ClearCalls);
        }

        [Fact]
        public async Task Reset_WhenTheFlagCannotBeChanged_Throws_AndNothingIsClearedOrRevoked() {
            var f = new Fixture();
            f.TwoFactor.Setup(m => m.SetTwoFactorEnabledAsync(It.IsAny<IdentityUser<int>>(), false))
                .ReturnsAsync(IdentityResult.Failed(new IdentityError { Code = "x" }));

            await Assert.ThrowsAsync<InvalidOperationException>(() => f.Create().ResetAsync(f.User, TestContext.Current.CancellationToken));

            Assert.Equal(0, f.Authenticator.ClearCalls);
            f.Tokens.Verify(t => t.RevokeAllSessionsAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task Reset_WhenCancelledBeforeStart_ChangesNothing() {
            var f = new Fixture();
            using var cts = new CancellationTokenSource();
            await cts.CancelAsync();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => f.Create().ResetAsync(f.User, cts.Token));

            Assert.Empty(f.Calls);
        }

        [Fact]
        public async Task Reset_RevokesTokensEvenWhenTheRequestIsCancelledAfterTheReset() {
            var f = new Fixture();
            using var cts = new CancellationTokenSource();
            f.Other.OnClear = () => { f.Calls.Add("clear-email"); cts.Cancel(); };
            // Cancellation after the last method cleared must not prevent revocation (it uses its own token).
            var result = await f.Create().ResetAsync(f.User, cts.Token);

            Assert.True(result.Succeeded);
            Assert.Contains("revoke", f.Calls);
        }

        [Fact]
        public async Task Reset_NullUser_Throws() {
            var f = new Fixture();
            await Assert.ThrowsAsync<ArgumentNullException>(() => f.Create().ResetAsync(null, TestContext.Current.CancellationToken));
        }

        // ---- endpoint ----

        private sealed class Builder(IServiceProvider services): IEndpointRouteBuilder {
            public ICollection<EndpointDataSource> DataSources { get; } = new List<EndpointDataSource>();
            public IServiceProvider ServiceProvider { get; } = services;
            public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
        }

        public sealed class AdminDto { }

        private sealed class EndpointFixture {
            public Mock<IUserManager<IdentityUser<int>>> Users { get; } = new();
            public Mock<ITwoFactorManagementService<IdentityUser<int>>> Admin { get; } = new();
            public ServiceProvider Provider { get; }

            public EndpointFixture(bool registerAdmin = true) {
                var services = new ServiceCollection();
                services.AddLogging().AddProblemDetails();
                services.AddSingleton(Users.Object);
                services.AddSingleton(Mock.Of<IUserMapper<IdentityUser<int>, AdminDto>>());
                if(registerAdmin)
                    services.AddSingleton(Admin.Object);
                Provider = services.BuildServiceProvider();
            }

            public static IReadOnlyList<RouteEndpoint> ResetEndpoints(Builder builder) =>
                builder.DataSources.SelectMany(s => s.Endpoints).OfType<RouteEndpoint>()
                    .Where(e => e.RoutePattern.RawText != null && e.RoutePattern.RawText.EndsWith("{userId}/two-factor", StringComparison.Ordinal)).ToList();

            public RouteEndpoint MapStandalone(string policy = null) {
                var builder = new Builder(Provider);
                builder.MapAdminTwoFactorApi<IdentityUser<int>>(policy);
                return Assert.Single(ResetEndpoints(builder));
            }

            public async Task<int> DeleteAsync(RouteEndpoint endpoint, string userId) {
                var context = new DefaultHttpContext { RequestServices = Provider };
                context.Request.Method = "DELETE";
                context.Request.RouteValues["userId"] = userId;
                context.Response.Body = new MemoryStream();
                await endpoint.RequestDelegate!(context);
                return context.Response.StatusCode;
            }
        }

        [Fact]
        public async Task Endpoint_ResetsAnExistingUser_With204() {
            var f = new EndpointFixture();
            var user = new IdentityUser<int> { Id = 7 };
            f.Users.Setup(u => u.FindByIdAsync("7")).ReturnsAsync(user);
            f.Admin.Setup(a => a.ResetAsync(user, It.IsAny<CancellationToken>())).ReturnsAsync(new Result());

            var status = await f.DeleteAsync(f.MapStandalone(), "7");

            Assert.Equal(StatusCodes.Status204NoContent, status);
            f.Admin.Verify(a => a.ResetAsync(user, It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task Endpoint_UnknownUser_Is404_AndNothingIsReset() {
            var f = new EndpointFixture();
            f.Users.Setup(u => u.FindByIdAsync("99")).ReturnsAsync((IdentityUser<int>)null);

            var status = await f.DeleteAsync(f.MapStandalone(), "99");

            Assert.Equal(StatusCodes.Status404NotFound, status);
            f.Admin.Verify(a => a.ResetAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public void Endpoint_IsDeleteOnAdminUsers_AndRequiresTheAdministratorRoleByDefault() {
            var endpoint = new EndpointFixture().MapStandalone();

            Assert.Equal("/admin/users/{userId}/two-factor", "/" + endpoint.RoutePattern.RawText.TrimStart('/'));
            Assert.Contains("DELETE", endpoint.Metadata.GetMetadata<HttpMethodMetadata>()!.HttpMethods);
            var authorize = Assert.Single(endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>());
            Assert.Equal("Administrator", authorize.Roles);
            Assert.Null(authorize.Policy);
        }

        [Fact]
        public void Endpoint_WithANamedPolicy_RequiresThatPolicyInsteadOfTheRole() {
            var endpoint = new EndpointFixture().MapStandalone("TwoFactorAdmin");

            var authorize = Assert.Single(endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>());
            Assert.Equal("TwoFactorAdmin", authorize.Policy);
            Assert.Null(authorize.Roles);
        }

        [Fact]
        public void Endpoint_WithoutTheTwoFactorServices_FailsAtMapTime() {
            var f = new EndpointFixture(registerAdmin: false);

            var ex = Assert.Throws<InvalidOperationException>(() => new Builder(f.Provider).MapAdminTwoFactorApi<IdentityUser<int>>());

            Assert.Contains("AddTwoFactor", ex.Message);
        }

        // ---- MapAdminUserApi integration ----

        [Fact]
        public void MapAdminUserApi_MapsTheResetInsideItsAuthorizedGroup_WhenTwoFactorIsRegistered() {
            var f = new EndpointFixture();
            var builder = new Builder(f.Provider);

            builder.MapAdminUserApi<IdentityUser<int>, AdminDto, int>();

            var reset = Assert.Single(EndpointFixture.ResetEndpoints(builder));
            var authorize = Assert.Single(reset.Metadata.GetOrderedMetadata<IAuthorizeData>());
            Assert.Equal("Administrator", authorize.Roles);
        }

        [Fact]
        public void MapAdminUserApi_WithAPolicy_AppliesItToTheReset() {
            var f = new EndpointFixture();
            var builder = new Builder(f.Provider);

            builder.MapAdminUserApi<IdentityUser<int>, AdminDto, int>("Admin");

            var reset = Assert.Single(EndpointFixture.ResetEndpoints(builder));
            Assert.Equal("Admin", Assert.Single(reset.Metadata.GetOrderedMetadata<IAuthorizeData>()).Policy);
        }

        [Fact]
        public void MapAdminUserApi_CanOptOutOfTheReset() {
            var f = new EndpointFixture();
            var builder = new Builder(f.Provider);

            builder.MapAdminUserApi<IdentityUser<int>, AdminDto, int>(mapTwoFactorReset: false);

            Assert.Empty(EndpointFixture.ResetEndpoints(builder));
        }

        [Fact]
        public void MapAdminUserApi_WithoutTwoFactor_MapsNoResetAndDoesNotFail() {
            var f = new EndpointFixture(registerAdmin: false);
            var builder = new Builder(f.Provider);

            builder.MapAdminUserApi<IdentityUser<int>, AdminDto, int>();

            Assert.Empty(EndpointFixture.ResetEndpoints(builder));
            Assert.NotEmpty(builder.DataSources.SelectMany(s => s.Endpoints));
        }
    }
}
