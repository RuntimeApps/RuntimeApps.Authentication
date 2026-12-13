using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using RuntimeApps.Authentication.Endpoints.Users;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using System.Net;
using System.Text;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// The admin "end every session" endpoint and the opt-in access token invalidation on role and claim changes.
    /// </summary>
    public sealed class SessionInvalidationEndpointTest {
        private static readonly IdentityUser<int> User = new() {
            Id = 7,
            UserName = "alice"
        };

        public sealed class AdminDto { }

        private sealed class Fixture {
            public Mock<IUserManager<IdentityUser<int>>> Users { get; } = new();
            public Mock<IUserRoleManager<IdentityUser<int>>> Roles { get; } = new();
            public Mock<IUserClaimManager<IdentityUser<int>>> Claims { get; } = new();
            public Mock<IRoleManager<IdentityRole<int>>> RoleStore { get; } = new();
            public Mock<ISessionRevocationService<IdentityUser<int>>> Revocation { get; } = new();
            public RecordingEventPublisher Events { get; } = new();
            public ServiceProvider Provider { get; }
            public RouteBuilder Routes { get; }

            public Fixture(bool registerRevocation = true) {
                Users.Setup(u => u.FindByIdAsync("7")).ReturnsAsync(User);
                RoleStore.Setup(r => r.RoleExistsAsync(It.IsAny<string>())).ReturnsAsync(true);
                Roles.Setup(r => r.AddToRoleAsync(User, "Editor")).ReturnsAsync(IdentityResult.Success);
                Roles.Setup(r => r.RemoveFromRoleAsync(User, "Editor")).ReturnsAsync(IdentityResult.Success);
                Claims.Setup(c => c.AddClaimAsync(User, It.IsAny<System.Security.Claims.Claim>())).ReturnsAsync(IdentityResult.Success);
                Claims.Setup(c => c.RemoveClaimAsync(User, It.IsAny<System.Security.Claims.Claim>())).ReturnsAsync(IdentityResult.Success);
                Claims.Setup(c => c.AddClaimsAsync(User, It.IsAny<IEnumerable<System.Security.Claims.Claim>>())).ReturnsAsync(IdentityResult.Success);
                Roles.Setup(r => r.AddToRolesAsync(User, It.IsAny<IEnumerable<string>>())).ReturnsAsync(IdentityResult.Success);
                Roles.Setup(r => r.RemoveFromRolesAsync(User, It.IsAny<IEnumerable<string>>())).ReturnsAsync(IdentityResult.Success);

                var services = new ServiceCollection();
                services.AddLogging().AddProblemDetails();
                services.AddSingleton(Users.Object);
                services.AddSingleton(Roles.Object);
                services.AddSingleton(Claims.Object);
                services.AddSingleton(RoleStore.Object);
                services.AddSingleton<IAuthenticationEventPublisher>(Events);
                services.AddSingleton(Mock.Of<IUserMapper<IdentityUser<int>, AdminDto>>());
                if(registerRevocation)
                    services.AddSingleton(Revocation.Object);
                Provider = services.BuildServiceProvider();
                Routes = new RouteBuilder(Provider);
            }

            public RouteEndpoint Find(string method, string routeEnd) => Routes.DataSources
                .SelectMany(source => source.Endpoints).OfType<RouteEndpoint>()
                .Single(endpoint => endpoint.RoutePattern.RawText != null && endpoint.RoutePattern.RawText.TrimStart('/').EndsWith(routeEnd, StringComparison.Ordinal)
                    && endpoint.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods.Contains(method) == true);

            public bool Has(string method, string routeEnd) => Routes.DataSources
                .SelectMany(source => source.Endpoints).OfType<RouteEndpoint>()
                .Any(endpoint => endpoint.RoutePattern.RawText != null && endpoint.RoutePattern.RawText.TrimStart('/').EndsWith(routeEnd, StringComparison.Ordinal)
                    && endpoint.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods.Contains(method) == true);

            public async Task<int> InvokeAsync(RouteEndpoint endpoint,
                                               string method,
                                               string userId,
                                               string roleName = null,
                                               string json = null,
                                               CancellationToken cancellationToken = default) {
                var context = new DefaultHttpContext { RequestServices = Provider };
                context.Request.Method = method;
                context.Request.Scheme = "https";
                context.Request.Host = new HostString("api.example.test");
                context.Request.Headers.Origin = "https://api.example.test";
                context.Connection.RemoteIpAddress = IPAddress.Loopback;
                context.RequestAborted = cancellationToken;
                context.Request.RouteValues["userId"] = userId;
                if(roleName != null)
                    context.Request.RouteValues["roleName"] = roleName;
                if(json != null) {
                    var bytes = Encoding.UTF8.GetBytes(json);
                    context.Request.ContentType = "application/json";
                    context.Request.Body = new MemoryStream(bytes);
                    context.Request.ContentLength = bytes.Length;
                    context.Features.Set<IHttpRequestBodyDetectionFeature>(new BodyDetectionFeature());
                }
                context.SetEndpoint(endpoint);
                context.Response.Body = new MemoryStream();
                await endpoint.RequestDelegate!(context);
                return context.Response.StatusCode;
            }
        }

        private sealed class BodyDetectionFeature: IHttpRequestBodyDetectionFeature {
            public bool CanHaveBody => true;
        }

        private sealed class RouteBuilder(IServiceProvider services): IEndpointRouteBuilder {
            public IServiceProvider ServiceProvider { get; } = services;
            public ICollection<EndpointDataSource> DataSources { get; } = new List<EndpointDataSource>();
            public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
        }

        private static CancellationToken Token => TestContext.Current.CancellationToken;

        // ---- admin: end every session ----

        [Fact]
        public async Task AdminSessions_RevokesTheSessionsOfAnExistingUser_With204() {
            var f = new Fixture();
            f.Routes.MapAdminUserApi<IdentityUser<int>, AdminDto, int>();

            var status = await f.InvokeAsync(f.Find("DELETE", "{userId}/sessions"), "DELETE", "7", cancellationToken: Token);

            Assert.Equal(StatusCodes.Status204NoContent, status);
            f.Revocation.Verify(r => r.RevokeAllSessionsAsync(User, It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task AdminSessions_UnknownUser_Answers404_AndRevokesNothing() {
            var f = new Fixture();
            f.Routes.MapAdminUserApi<IdentityUser<int>, AdminDto, int>();

            var status = await f.InvokeAsync(f.Find("DELETE", "{userId}/sessions"), "DELETE", "999", cancellationToken: Token);

            Assert.Equal(StatusCodes.Status404NotFound, status);
            f.Revocation.Verify(r => r.RevokeAllSessionsAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task AdminSessions_CancelledRequest_Throws_AndRevokesNothing() {
            var f = new Fixture();
            f.Routes.MapAdminUserApi<IdentityUser<int>, AdminDto, int>();
            using var cts = new CancellationTokenSource();
            await cts.CancelAsync();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                f.InvokeAsync(f.Find("DELETE", "{userId}/sessions"), "DELETE", "7", cancellationToken: cts.Token));

            f.Revocation.Verify(r => r.RevokeAllSessionsAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public void AdminSessions_AreInsideTheAdministratorGroup() {
            var f = new Fixture();
            f.Routes.MapAdminUserApi<IdentityUser<int>, AdminDto, int>();

            var authorize = Assert.Single(f.Find("DELETE", "{userId}/sessions").Metadata.GetOrderedMetadata<IAuthorizeData>());

            Assert.Equal("Administrator", authorize.Roles);
        }

        [Fact]
        public void AdminSessions_WithAPolicy_UseThatPolicy() {
            var f = new Fixture();
            f.Routes.MapAdminUserApi<IdentityUser<int>, AdminDto, int>("Admin");

            var authorize = Assert.Single(f.Find("DELETE", "{userId}/sessions").Metadata.GetOrderedMetadata<IAuthorizeData>());

            Assert.Equal("Admin", authorize.Policy);
        }

        [Fact]
        public void AdminSessions_CanBeLeftOut() {
            var f = new Fixture();
            f.Routes.MapAdminUserApi<IdentityUser<int>, AdminDto, int>(mapSessionRevocation: false);

            Assert.False(f.Has("DELETE", "{userId}/sessions"));
        }

        [Fact]
        public void AdminSessions_AreNotMapped_WhenTheRevocationServiceIsNotRegistered() {
            var f = new Fixture(registerRevocation: false);

            f.Routes.MapAdminUserApi<IdentityUser<int>, AdminDto, int>();

            Assert.False(f.Has("DELETE", "{userId}/sessions"));
            // The rest of the admin group is still mapped: its create-user endpoint (a POST with no further route segment).
            Assert.Contains(f.Routes.DataSources.SelectMany(source => source.Endpoints).OfType<RouteEndpoint>(),
                endpoint => endpoint.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods.Contains("POST") == true);
        }

        // ---- role and claim changes ----

        [Theory]
        [InlineData("POST")]
        [InlineData("DELETE")]
        public async Task RoleChange_WhenOptedIn_InvalidatesTheUsersAccessTokens(string method) {
            var f = new Fixture();
            f.Routes.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>();

            var status = await f.InvokeAsync(f.Find(method, "{userId}/Role/{roleName}"), method, "7", "Editor", cancellationToken: Token);

            Assert.Equal(StatusCodes.Status200OK, status);
            f.Revocation.Verify(r => r.InvalidateAccessTokensAsync(User, It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Once);
            // Only the stamp is rotated: refresh sessions survive so the client can refresh into the new roles.
            f.Revocation.Verify(r => r.RevokeAllSessionsAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task BulkRoleAssignment_WithAnUnknownRole_Answers400_AndChangesNothing() {
            var f = new Fixture();
            f.RoleStore.Setup(r => r.RoleExistsAsync("Ghost")).ReturnsAsync(false);
            f.Routes.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>();

            var status = await f.InvokeAsync(f.Find("POST", "{userId}/Role"), "POST", "7", json: "{\"roles\":[\"Editor\",\"Ghost\"]}", cancellationToken: Token);

            Assert.Equal(StatusCodes.Status400BadRequest, status);
            f.Roles.Verify(r => r.AddToRolesAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<IEnumerable<string>>()), Times.Never);
            f.Roles.Verify(r => r.AddToRoleAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>()), Times.Never);
            f.Revocation.Verify(r => r.InvalidateAccessTokensAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
            Assert.Empty(f.Events.Events);
        }

        [Fact]
        public async Task SingleRoleAssignment_WithAnUnknownRole_Answers400_AndChangesNothing() {
            var f = new Fixture();
            f.RoleStore.Setup(r => r.RoleExistsAsync("Ghost")).ReturnsAsync(false);
            f.Routes.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>();

            var status = await f.InvokeAsync(f.Find("POST", "{userId}/Role/{roleName}"), "POST", "7", "Ghost", cancellationToken: Token);

            Assert.Equal(StatusCodes.Status400BadRequest, status);
            f.Roles.Verify(r => r.AddToRoleAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>()), Times.Never);
            Assert.Empty(f.Events.Events);
        }

        [Fact]
        public async Task BulkRoleAssignment_ChecksEachDistinctRoleOnce_AndAssignsWhenAllExist() {
            var f = new Fixture();
            f.Routes.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>();

            var status = await f.InvokeAsync(f.Find("POST", "{userId}/Role"), "POST", "7", json: "{\"roles\":[\"Editor\",\"Editor\",\"Auditor\"]}", cancellationToken: Token);

            Assert.Equal(StatusCodes.Status200OK, status);
            f.RoleStore.Verify(r => r.RoleExistsAsync("Editor"), Times.Once);
            f.RoleStore.Verify(r => r.RoleExistsAsync("Auditor"), Times.Once);
            f.Roles.Verify(r => r.AddToRolesAsync(User, It.IsAny<IEnumerable<string>>()), Times.Once);
        }

        [Fact]
        public async Task RoleAssignment_ForAnUnknownUser_Answers404_BeforeLookingUpRoles() {
            var f = new Fixture();
            f.Routes.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>();

            var status = await f.InvokeAsync(f.Find("POST", "{userId}/Role/{roleName}"), "POST", "999", "Ghost", cancellationToken: Token);

            Assert.Equal(StatusCodes.Status404NotFound, status);
            f.RoleStore.Verify(r => r.RoleExistsAsync(It.IsAny<string>()), Times.Never);
        }

        [Fact]
        public async Task RoleRemoval_DoesNotRequireTheRoleToExist() {
            var f = new Fixture();
            f.RoleStore.Setup(r => r.RoleExistsAsync(It.IsAny<string>())).ReturnsAsync(false);
            f.Routes.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>();

            var status = await f.InvokeAsync(f.Find("DELETE", "{userId}/Role/{roleName}"), "DELETE", "7", "Editor", cancellationToken: Token);

            Assert.Equal(StatusCodes.Status200OK, status);
            f.RoleStore.Verify(r => r.RoleExistsAsync(It.IsAny<string>()), Times.Never);
        }

        [Fact]
        public async Task RoleChange_ThatFails_DoesNotInvalidateAnything() {
            var f = new Fixture();
            f.Roles.Setup(r => r.AddToRoleAsync(User, "Editor")).ReturnsAsync(IdentityResult.Failed(new IdentityError { Code = "Nope" }));
            f.Routes.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>();

            var status = await f.InvokeAsync(f.Find("POST", "{userId}/Role/{roleName}"), "POST", "7", "Editor", cancellationToken: Token);

            Assert.NotEqual(StatusCodes.Status200OK, status);
            f.Revocation.Verify(r => r.InvalidateAccessTokensAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task RoleChange_ForAnUnknownUser_Answers404_AndInvalidatesNothing() {
            var f = new Fixture();
            f.Routes.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>();

            var status = await f.InvokeAsync(f.Find("POST", "{userId}/Role/{roleName}"), "POST", "999", "Editor", cancellationToken: Token);

            Assert.Equal(StatusCodes.Status404NotFound, status);
            f.Revocation.Verify(r => r.InvalidateAccessTokensAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task RoleChanges_PublishRoleAssignedAndRoleRemoved_ForTheTargetUser() {
            var f = new Fixture();
            f.Routes.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>();

            await f.InvokeAsync(f.Find("POST", "{userId}/Role/{roleName}"), "POST", "7", "Editor", cancellationToken: Token);
            await f.InvokeAsync(f.Find("DELETE", "{userId}/Role/{roleName}"), "DELETE", "7", "Editor", cancellationToken: Token);

            Assert.Collection(f.Events.Events,
                first => Assert.Equal("Editor", Assert.IsType<RoleAssigned>(first).Role),
                second => Assert.Equal("Editor", Assert.IsType<RoleRemoved>(second).Role));
            Assert.All(f.Events.Events, item => Assert.Equal("7", item.SubjectUserId));
        }

        [Fact]
        public async Task BulkRoleChanges_PublishOneEventPerDistinctRole() {
            var f = new Fixture();
            f.Routes.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>();

            await f.InvokeAsync(f.Find("POST", "{userId}/Role"), "POST", "7", json: "{\"roles\":[\"Editor\",\"Editor\",\"Auditor\"]}", cancellationToken: Token);

            Assert.Equal(new[] { "Editor", "Auditor" }, f.Events.Events.Select(item => Assert.IsType<RoleAssigned>(item).Role));
        }

        [Fact]
        public async Task RoleChange_ThatFailsOrTargetsAnUnknownUser_PublishesNothing() {
            var f = new Fixture();
            f.Roles.Setup(r => r.AddToRoleAsync(User, "Editor")).ReturnsAsync(IdentityResult.Failed(new IdentityError { Code = "Nope" }));
            f.Routes.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>();

            await f.InvokeAsync(f.Find("POST", "{userId}/Role/{roleName}"), "POST", "7", "Editor", cancellationToken: Token);
            await f.InvokeAsync(f.Find("POST", "{userId}/Role/{roleName}"), "POST", "999", "Editor", cancellationToken: Token);

            Assert.Empty(f.Events.Events);
        }

        [Fact]
        public async Task ClaimChanges_PublishTheClaimTypeOnly_NeverTheValue() {
            var f = new Fixture();
            f.Routes.MapUserClaimManageApi<IdentityUser<int>>();
            const string body = "{\"type\":\"department\",\"value\":\"secret-VALUE\"}";

            await f.InvokeAsync(f.Find("POST", "{userId}/claim"), "POST", "7", json: body, cancellationToken: Token);
            await f.InvokeAsync(f.Find("DELETE", "{userId}/claim"), "DELETE", "7", json: body, cancellationToken: Token);

            Assert.Collection(f.Events.Events,
                first => Assert.Equal("department", Assert.IsType<ClaimAdded>(first).ClaimType),
                second => Assert.Equal("department", Assert.IsType<ClaimRemoved>(second).ClaimType));
            Assert.All(f.Events.Events, item => Assert.Equal("7", item.SubjectUserId));
            Assert.DoesNotContain("secret-VALUE", f.Events.Serialized());
        }

        [Fact]
        public async Task BulkClaimChange_PublishesOneEventPerDistinctType_AndNoneWhenTheUserIsUnknown() {
            var f = new Fixture();
            f.Routes.MapUserClaimManageApi<IdentityUser<int>>();
            const string body = "{\"claims\":[{\"type\":\"a\",\"value\":\"v1-VALUE\"},{\"type\":\"a\",\"value\":\"v2-VALUE\"},{\"type\":\"b\",\"value\":\"v3-VALUE\"}]}";

            await f.InvokeAsync(f.Find("POST", "{userId}/claim/bulk"), "POST", "999", json: body, cancellationToken: Token);
            Assert.Empty(f.Events.Events);

            await f.InvokeAsync(f.Find("POST", "{userId}/claim/bulk"), "POST", "7", json: body, cancellationToken: Token);

            Assert.Equal(new[] { "a", "b" }, f.Events.Events.Select(item => Assert.IsType<ClaimAdded>(item).ClaimType));
            Assert.DoesNotContain("-VALUE", f.Events.Serialized());
        }

        [Fact]
        public void NotOptingIn_DoesNotRequireTheRevocationService() {
            var f = new Fixture(registerRevocation: false);

            f.Routes.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>();
            f.Routes.MapUserClaimManageApi<IdentityUser<int>>();

            Assert.True(f.Has("POST", "{userId}/Role/{roleName}"));
        }
    }
}
