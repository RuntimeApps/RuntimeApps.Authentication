using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using RuntimeApps.Authentication.Endpoints.Roles;
using RuntimeApps.Authentication.Endpoints.Users;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Test {
    /// <summary>The user and role management endpoints are closed to everyone but administrators unless a policy is named.</summary>
    public sealed class UserAndRoleEndpointAuthorizationTest {
        public sealed class UserDto { }

        private sealed class Builder(IServiceProvider services): IEndpointRouteBuilder {
            public ICollection<EndpointDataSource> DataSources { get; } = new List<EndpointDataSource>();
            public IServiceProvider ServiceProvider { get; } = services;
            public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
            public IReadOnlyList<RouteEndpoint> Endpoints =>
                DataSources.SelectMany(source => source.Endpoints).OfType<RouteEndpoint>().ToList();
        }

        public static TheoryData<string> Maps => new() {
            "user-get", "user-claim-get", "user-claim-manage", "user-role-get", "user-role-manage",
            "role-get", "role-manage", "role-claim-get", "role-claim-manage"
        };

        // The handlers' parameters are only recognised as services when they are registered, so register the ones they use.
        private static IServiceProvider Services() => new ServiceCollection()
            .AddSingleton(Mock.Of<IUserManager<IdentityUser<int>>>())
            .AddSingleton(Mock.Of<IUserRoleManager<IdentityUser<int>>>())
            .AddSingleton(Mock.Of<IUserClaimManager<IdentityUser<int>>>())
            .AddSingleton(Mock.Of<IRoleManager<IdentityRole<int>>>())
            .AddSingleton(Mock.Of<IUserMapper<IdentityUser<int>, UserDto>>())
            .BuildServiceProvider();

        private static Builder Map(string name, string policy) {
            var builder = new Builder(Services());
            switch(name) {
                case "user-get":
                    builder.MapUserGetApi<IdentityUser<int>, UserDto>(policy);
                    break;
                case "user-claim-get":
                    builder.MapUserClaimGetApi<IdentityUser<int>>(policy);
                    break;
                case "user-claim-manage":
                    builder.MapUserClaimManageApi<IdentityUser<int>>(policy);
                    break;
                case "user-role-get":
                    builder.MapUserRoleGetApi<IdentityUser<int>>(policy);
                    break;
                case "user-role-manage":
                    builder.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>(policy);
                    break;
                case "role-get":
                    builder.MapRoleGetApi<IdentityRole<int>>(policy);
                    break;
                case "role-manage":
                    builder.MapRoleManageApi<IdentityRole<int>>(policy);
                    break;
                case "role-claim-get":
                    builder.MapRoleClaimGetApi<IdentityRole<int>>(policy);
                    break;
                case "role-claim-manage":
                    builder.MapRoleClaimManageApi<IdentityRole<int>>(policy);
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(name));
            }
            return builder;
        }

        [Theory]
        [MemberData(nameof(Maps))]
        public void EveryEndpoint_RequiresTheAdministratorRole_ByDefault(string name) {
            var endpoints = Map(name, null).Endpoints;

            Assert.NotEmpty(endpoints);
            foreach(var endpoint in endpoints) {
                var authorize = Assert.Single(endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>());
                Assert.Equal("Administrator", authorize.Roles);
                Assert.Null(authorize.Policy);
                Assert.Empty(endpoint.Metadata.GetOrderedMetadata<IAllowAnonymous>());
            }
        }

        [Theory]
        [MemberData(nameof(Maps))]
        public void EveryEndpoint_UsesTheNamedPolicy_InsteadOfTheRole(string name) {
            var endpoints = Map(name, "UserManager").Endpoints;

            Assert.NotEmpty(endpoints);
            foreach(var endpoint in endpoints) {
                var authorize = Assert.Single(endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>());
                Assert.Equal("UserManager", authorize.Policy);
                Assert.Null(authorize.Roles);
            }
        }

        [Theory]
        [InlineData("")]
        [InlineData("  ")]
        public void ABlankPolicyName_FallsBackToTheAdministratorRole(string policy) {
            var endpoints = Map("user-role-manage", policy).Endpoints;

            Assert.All(endpoints, endpoint =>
                Assert.Equal("Administrator", Assert.Single(endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>()).Roles));
        }

        [Fact]
        public void ParentGroupAuthorization_AppliesInAddition() {
            var builder = new Builder(Services());
            builder.MapGroup("api/user").RequireAuthorization("Parent").MapUserRoleGetApi<IdentityUser<int>>("Child");

            var policies = Assert.Single(builder.Endpoints).Metadata.GetOrderedMetadata<IAuthorizeData>()
                .Select(item => item.Policy).Order().ToArray();

            // Both must pass: the parent's rule is not replaced by the method's.
            Assert.Equal(["Child", "Parent"], policies);
        }
    }
}
