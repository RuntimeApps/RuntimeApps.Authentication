using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Moq;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.Account;
using RuntimeApps.Authentication.Endpoints.Authentication;
using RuntimeApps.Authentication.Endpoints.EmailChange;
using RuntimeApps.Authentication.Endpoints.ExternalLogin;
using RuntimeApps.Authentication.Endpoints.Password;
using RuntimeApps.Authentication.Endpoints.Registration;
using RuntimeApps.Authentication.Endpoints.Roles;
using RuntimeApps.Authentication.Endpoints.Session;
using RuntimeApps.Authentication.Endpoints.TwoFactor;
using RuntimeApps.Authentication.Endpoints.Users;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.EmailChange.Contracts;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.PasswordRecovery.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.RefreshTokens.Contracts;
using RuntimeApps.Authentication.Features.Registration.Contracts;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using System.Security.Claims;
using System.Text;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// Records what every Map function exposes, so a change to how endpoints are mapped cannot silently change a route, name,
    /// access rule, origin check, rate limit or declared status code. The application here uses cookie sessions, ASP.NET Core
    /// rate limiting and every optional feature.
    /// </summary>
    public sealed class EndpointMappingContractTest {
        private const string ownOrigin = "https://api.example.test";
        private const string untrustedOrigin = "https://evil.example";

        // METHOD route | name | tags | access | origin check | rate limit | declared status codes
        private static readonly Dictionary<string, string[]> expected = new() {
            ["authentication"] = [
                "POST login | Authentication_Login | Authentication | anon | origin | auth-login | 200,202,400,401,429",
                "POST login/external | Authentication_ExternalLogin | Authentication | anon | origin | auth-external-login | 200,202,400,401,429",
                "POST login/two-factor | Authentication_LoginTwoFactor | Authentication | anon | origin | auth-two-factor-login | 200,400,401,429",
                "POST login/two-factor/send | Authentication_SendTwoFactorCode | Authentication | anon | origin | auth-two-factor-send | 204,400,401,429"
            ],
            ["registration"] = [
                "POST register | Registration_Register | Registration | anon | - | auth-register | 202,400,429"
            ],
            ["verification"] = [
                "POST register/verify | Verification_VerifyRegistration | Verification | anon | - | auth-register-verify | 200,400,403,429",
                "POST register/resend | Verification_ResendRegistration | Verification | anon | - | auth-register-resend | 202,400,429"
            ],
            ["admin-user"] = [
                "POST admin/users | - | Administrator APIs | role:Administrator | origin | - | 200,400,401,403",
                "DELETE admin/users/{userId}/two-factor | AdminUserTwoFactor_Reset | Administrator APIs | role:Administrator | origin | - | 204,401,403,404",
                "DELETE admin/users/{userId}/sessions | AdminUserSessions_Revoke | Administrator APIs | role:Administrator | origin | - | 204,401,403,404"
            ],
            ["admin-user-create-only"] = [
                "POST admin/users | - | Administrator APIs | role:Administrator | origin | - | 200,400,401,403"
            ],
            ["account"] = [
                "GET / | AccountManagement_Get | Account management | user | - | - | 200,401,403",
                "POST password/change | AccountManagement_ChangePassword | Account management | user | origin | auth-password-change | 200,400,401,403,429",
                "POST password | AccountManagement_AddPassword | Account management | user | origin | - | 200,400,401,403",
                "GET logins | AccountManagement_ListExternalLogins | Account management | user | - | - | 200,401,403",
                "POST logins/link | AccountManagement_LinkExternalLogin | Account management | user | origin | auth-external-link | 200,400,401,403,409,429",
                "POST logins/unlink | AccountManagement_UnlinkExternalLogin | Account management | user | origin | - | 200,400,401,403,409",
                "GET two-factor | AccountManagement_GetTwoFactor | Account management | user | - | - | 200,401,403",
                "POST two-factor/methods/{method}/setup | AccountManagement_SetUpTwoFactor | Account management | user | origin | auth-two-factor-management | 200,400,401,403,409,423,429",
                "POST two-factor/methods/{method}/confirm | AccountManagement_ConfirmTwoFactor | Account management | user | origin | auth-two-factor-management | 200,400,401,403,409,423,429",
                "POST two-factor/disable | AccountManagement_DisableTwoFactor | Account management | user | origin | auth-two-factor-management | 200,400,401,403,409,423,429"
            ],
            ["account-without-password"] = [
                "GET / | AccountManagement_Get | Account management | user | - | - | 200,401,403",
                "GET logins | AccountManagement_ListExternalLogins | Account management | user | - | - | 200,401,403",
                "POST logins/link | AccountManagement_LinkExternalLogin | Account management | user | origin | auth-external-link | 200,400,401,403,409,429",
                "POST logins/unlink | AccountManagement_UnlinkExternalLogin | Account management | user | origin | - | 200,400,401,403,409",
                "GET two-factor | AccountManagement_GetTwoFactor | Account management | user | - | - | 200,401,403",
                "POST two-factor/methods/{method}/setup | AccountManagement_SetUpTwoFactor | Account management | user | origin | auth-two-factor-management | 200,400,401,403,409,423,429",
                "POST two-factor/methods/{method}/confirm | AccountManagement_ConfirmTwoFactor | Account management | user | origin | auth-two-factor-management | 200,400,401,403,409,423,429",
                "POST two-factor/disable | AccountManagement_DisableTwoFactor | Account management | user | origin | auth-two-factor-management | 200,400,401,403,409,423,429"
            ],
            ["password-recovery"] = [
                "POST forgot-password | PasswordRecovery_Forgot | Password recovery | anon | - | auth-forgot-password | 200,429",
                "POST reset-password | PasswordRecovery_Reset | Password recovery | anon | - | auth-reset-password | 200,400,429"
            ],
            ["session"] = [
                "POST refresh | Session_Refresh | Sessions | anon | origin | auth-refresh | 200,204,400,401,403,429,500",
                "POST logout | Session_Logout | Sessions | anon | origin | - | 204,400,403",
                "POST logout/all | Session_LogoutAll | Sessions | user | origin | - | 204,401,403"
            ],
            ["email-change"] = [
                "POST email/change | EmailChange_Start | Account management | user | origin | auth-email-change | 202,400,401,403,423,429",
                "POST email/change/verify | EmailChange_Verify | Account management | user | origin | auth-email-change-verify | 200,400,401,403,429",
                "POST email/change/resend | EmailChange_Resend | Account management | user | origin | auth-email-change-resend | 202,400,401,429"
            ],
            ["admin-email"] = [
                "PUT admin/users/{userId}/email | AdminUserEmail_Update | Administrator APIs | role:Administrator | origin | - | 204,400,401,403,404,409"
            ],
            ["admin-two-factor"] = [
                "DELETE admin/users/{userId}/two-factor | AdminUserTwoFactor_Reset | Administrator APIs | role:Administrator | origin | - | 204,401,403,404"
            ],
            ["user-get"] = [
                "GET {userId} | - | Users | role:Administrator | - | - | 200,404",
                "GET / | - | Users | role:Administrator | - | - | 200,404"
            ],
            ["user-claim-get"] = [
                "GET {userId}/claim | - | User claims | role:Administrator | - | - | 200,404"
            ],
            ["user-claim-manage"] = [
                "POST {userId}/claim | - | User claims | role:Administrator | origin | - | 200,400,404",
                "DELETE {userId}/claim | - | User claims | role:Administrator | origin | - | 200,400,404",
                "POST {userId}/claim/bulk | - | User claims | role:Administrator | origin | - | 200,400,404",
                "DELETE {userId}/claim/bulk | - | User claims | role:Administrator | origin | - | 200,400,404"
            ],
            ["user-role-get"] = [
                "GET {userId}/Role | - | User roles | role:Administrator | - | - | 200,404"
            ],
            ["user-role-manage"] = [
                "POST {userId}/Role | - | User roles | role:Administrator | origin | - | 200,400,404",
                "DELETE {userId}/Role | - | User roles | role:Administrator | origin | - | 200,400,404",
                "POST {userId}/Role/{roleName} | - | User roles | role:Administrator | origin | - | 200,400,404",
                "DELETE {userId}/Role/{roleName} | - | User roles | role:Administrator | origin | - | 200,400,404"
            ],
            ["role-get"] = [
                "GET {roleId} | - | Roles | role:Administrator | - | - | 200,404",
                "GET name/{roleName} | - | Roles | role:Administrator | - | - | 200,404",
                "GET / | - | Roles | role:Administrator | - | - | 200"
            ],
            ["role-manage"] = [
                "POST / | - | Roles | role:Administrator | origin | - | 200,400",
                "PUT / | - | Roles | role:Administrator | origin | - | 200,400",
                "DELETE {roleId} | - | Roles | role:Administrator | origin | - | 200,400,404"
            ],
            ["role-claim-get"] = [
                "GET {roleId}/Claim | - | Role claims | role:Administrator | - | - | 200,404"
            ],
            ["role-claim-manage"] = [
                "POST {roleId}/Claim | - | Role claims | role:Administrator | origin | - | 200,400,404",
                "DELETE {roleId}/Claim | - | Role claims | role:Administrator | origin | - | 200,400,404"
            ]
        };

        public static TheoryData<string> Maps => new(expected.Keys);

        [Theory]
        [MemberData(nameof(Maps))]
        public async Task MapFunction_ExposesExactlyTheRecordedEndpoints(string map) {
            var limiter = new RecordingLimiter();
            using var services = CreateServices(limiter);
            var routes = new RouteBuilder(services);
            Map(routes, map);

            var actual = new List<string>();
            foreach(var endpoint in routes.DataSources.SelectMany(source => source.Endpoints).Cast<RouteEndpoint>())
                actual.Add(await Describe(endpoint, services, limiter));

            Assert.Equal(Join(expected[map]), Join(actual));
        }

        [Theory]
        [InlineData("admin-user-create-only")]
        [InlineData("user-get")]
        [InlineData("user-claim-get")]
        [InlineData("user-claim-manage")]
        [InlineData("user-role-get")]
        [InlineData("user-role-manage")]
        [InlineData("role-get")]
        [InlineData("role-manage")]
        [InlineData("role-claim-get")]
        [InlineData("role-claim-manage")]
        public void MapFunction_ManagementEndpoints_HaveASummaryAndNoName(string map) {
            using var services = CreateServices(new RecordingLimiter());
            var routes = new RouteBuilder(services);
            Map(routes, map);

            var endpoints = routes.DataSources.SelectMany(source => source.Endpoints).ToList();

            Assert.NotEmpty(endpoints);
            foreach(var endpoint in endpoints) {
                Assert.False(string.IsNullOrWhiteSpace(endpoint.Metadata.GetMetadata<IEndpointSummaryMetadata>()?.Summary));
                // A name would make mapping the same function on a second group fail.
                Assert.Null(endpoint.Metadata.GetMetadata<IEndpointNameMetadata>());
            }
        }

        public static TheoryData<string, string, string> SingleMaps => new() {
            { "password-login", "authentication", "POST login |" },
            { "external-login", "authentication", "POST login/external |" },
            { "two-factor-login", "authentication", "POST login/two-factor |" },
            { "two-factor-send", "authentication", "POST login/two-factor/send |" },
            { "get-account", "account", "GET / |" },
            { "change-password", "account", "POST password/change |" },
            { "add-password", "account", "POST password |" },
            { "list-external-logins", "account", "GET logins |" },
            { "link-external-login", "account", "POST logins/link |" },
            { "unlink-external-login", "account", "POST logins/unlink |" },
            { "get-two-factor", "account", "GET two-factor |" },
            { "two-factor-setup", "account", "POST two-factor/methods/{method}/setup |" },
            { "two-factor-confirm", "account", "POST two-factor/methods/{method}/confirm |" },
            { "two-factor-disable", "account", "POST two-factor/disable |" },
            { "forgot-password", "password-recovery", "POST forgot-password |" },
            { "reset-password", "password-recovery", "POST reset-password |" },
            { "verify-registration", "verification", "POST register/verify |" },
            { "resend-registration", "verification", "POST register/resend |" },
            { "refresh", "session", "POST refresh |" },
            { "logout", "session", "POST logout |" },
            { "logout-all", "session", "POST logout/all |" },
            { "start-email-change", "email-change", "POST email/change |" },
            { "verify-email-change", "email-change", "POST email/change/verify |" },
            { "resend-email-change", "email-change", "POST email/change/resend |" },
            { "admin-create-user", "admin-user", "POST admin/users |" },
            { "admin-session", "admin-user", "DELETE admin/users/{userId}/sessions |" },
            { "user-by-id", "user-get", "GET {userId} |" },
            { "user-by-name", "user-get", "GET / |" },
            { "add-user-claim", "user-claim-manage", "POST {userId}/claim |" },
            { "remove-user-claim", "user-claim-manage", "DELETE {userId}/claim |" },
            { "add-user-claims", "user-claim-manage", "POST {userId}/claim/bulk |" },
            { "remove-user-claims", "user-claim-manage", "DELETE {userId}/claim/bulk |" },
            { "add-user-roles", "user-role-manage", "POST {userId}/Role |" },
            { "remove-user-roles", "user-role-manage", "DELETE {userId}/Role |" },
            { "add-user-role", "user-role-manage", "POST {userId}/Role/{roleName} |" },
            { "remove-user-role", "user-role-manage", "DELETE {userId}/Role/{roleName} |" },
            { "role-by-id", "role-get", "GET {roleId} |" },
            { "role-by-name", "role-get", "GET name/{roleName} |" },
            { "role-list", "role-get", "GET / |" },
            { "create-role", "role-manage", "POST / |" },
            { "update-role", "role-manage", "PUT / |" },
            { "delete-role", "role-manage", "DELETE {roleId} |" },
            { "add-role-claim", "role-claim-manage", "POST {roleId}/Claim |" },
            { "remove-role-claim", "role-claim-manage", "DELETE {roleId}/Claim |" }
        };

        [Theory]
        [MemberData(nameof(SingleMaps))]
        public async Task SingleMapFunction_ExposesOnlyItsEndpoint_AsTheGroupFunctionDoes(string map, string group, string endpoint) {
            var limiter = new RecordingLimiter();
            using var services = CreateServices(limiter);
            var routes = new RouteBuilder(services);
            Map(routes, map);

            var mapped = Assert.Single(routes.DataSources.SelectMany(source => source.Endpoints).Cast<RouteEndpoint>());

            Assert.Equal(expected[group].Single(line => line.StartsWith(endpoint, StringComparison.Ordinal)), await Describe(mapped, services, limiter));
        }

        [Theory]
        [InlineData("password-login")]
        [InlineData("external-login")]
        [InlineData("two-factor-login")]
        [InlineData("two-factor-send")]
        [InlineData("get-account")]
        [InlineData("change-password")]
        [InlineData("add-password")]
        [InlineData("list-external-logins")]
        [InlineData("link-external-login")]
        [InlineData("unlink-external-login")]
        [InlineData("get-two-factor")]
        [InlineData("two-factor-setup")]
        [InlineData("two-factor-confirm")]
        [InlineData("two-factor-disable")]
        [InlineData("forgot-password")]
        [InlineData("reset-password")]
        [InlineData("verify-registration")]
        [InlineData("resend-registration")]
        [InlineData("refresh")]
        [InlineData("logout")]
        [InlineData("logout-all")]
        [InlineData("start-email-change")]
        [InlineData("verify-email-change")]
        [InlineData("resend-email-change")]
        [InlineData("admin-create-user")]
        [InlineData("admin-session")]
        [InlineData("user-by-id")]
        [InlineData("user-by-name")]
        [InlineData("add-user-claim")]
        [InlineData("remove-user-claim")]
        [InlineData("add-user-claims")]
        [InlineData("remove-user-claims")]
        [InlineData("add-user-roles")]
        [InlineData("remove-user-roles")]
        [InlineData("add-user-role")]
        [InlineData("remove-user-role")]
        [InlineData("role-by-id")]
        [InlineData("role-by-name")]
        [InlineData("role-list")]
        [InlineData("create-role")]
        [InlineData("update-role")]
        [InlineData("delete-role")]
        [InlineData("add-role-claim")]
        [InlineData("remove-role-claim")]
        public void SingleMapFunction_WithoutItsServices_FailsWhenMapping(string map) {
            using var services = new ServiceCollection().BuildServiceProvider();
            var routes = new RouteBuilder(services);

            Assert.Throws<InvalidOperationException>(() => Map(routes, map));
            Assert.Empty(routes.DataSources.SelectMany(source => source.Endpoints));
        }

        public static TheoryData<string> AdministratorMaps => new(new[] {
            "admin-create-user",
            "admin-session",
            "user-by-id",
            "user-by-name",
            "add-user-claim",
            "remove-user-claim",
            "add-user-claims",
            "remove-user-claims",
            "add-user-roles",
            "remove-user-roles",
            "add-user-role",
            "remove-user-role",
            "role-by-id",
            "role-by-name",
            "role-list",
            "create-role",
            "update-role",
            "delete-role",
            "add-role-claim",
            "remove-role-claim",
            "admin-two-factor",
            "admin-email",
            "user-claim-get",
            "user-role-get",
            "role-claim-get"
        });

        [Theory]
        [MemberData(nameof(AdministratorMaps))]
        public async Task AdministratorMapFunction_RejectsAnonymousAndNonAdministratorCallers(string map) {
            var (anonymous, user, administrator) = await Authorize(map, null, Caller("Administrator"));

            Assert.False(anonymous);
            Assert.False(user);
            Assert.True(administrator);
        }

        [Theory]
        [MemberData(nameof(AdministratorMaps))]
        public async Task AdministratorMapFunction_WithAPolicy_AllowsOnlyCallersWhoPassIt(string map) {
            var (anonymous, user, support) = await Authorize(map, "Support", Caller("SupportRole"));
            var (_, _, administrator) = await Authorize(map, "Support", Caller("Administrator"));

            Assert.False(anonymous);
            Assert.False(user);
            Assert.True(support);
            Assert.False(administrator);
        }

        private static async Task<(bool Anonymous, bool User, bool Allowed)> Authorize(string map, string policy, ClaimsPrincipal allowedCaller) {
            using var services = CreateServices(new RecordingLimiter());
            var routes = new RouteBuilder(services);
            MapAdministrator(routes, map, policy);
            var endpoint = Assert.Single(routes.DataSources.SelectMany(source => source.Endpoints));
            Assert.True(endpoint.Metadata.GetMetadata<IAllowAnonymous>() == null);

            var combined = await AuthorizationPolicy.CombineAsync(
                services.GetRequiredService<IAuthorizationPolicyProvider>(),
                endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>());
            var authorization = services.GetRequiredService<IAuthorizationService>();
            async Task<bool> Allows(ClaimsPrincipal caller) => (await authorization.AuthorizeAsync(caller, null, combined)).Succeeded;

            return (await Allows(new ClaimsPrincipal(new ClaimsIdentity())), await Allows(Caller("User")), await Allows(allowedCaller));
        }

        private static ClaimsPrincipal Caller(string role) =>
            new(new ClaimsIdentity([new Claim(ClaimTypes.Role, role)], "test"));

        private static void MapAdministrator(IEndpointRouteBuilder routes, string map, string policy) {
            switch(map) {
                case "admin-create-user":
                    routes.MapAdminCreateUserApi<IdentityUser<int>, UserDto, int>(policy);
                    break;
                case "admin-session":
                    routes.MapAdminSessionApi<IdentityUser<int>>(policy);
                    break;
                case "user-by-id":
                    routes.MapUserByIdApi<IdentityUser<int>, UserDto>(policy);
                    break;
                case "user-by-name":
                    routes.MapUserByNameApi<IdentityUser<int>, UserDto>(policy);
                    break;
                case "add-user-claim":
                    routes.MapAddUserClaimApi<IdentityUser<int>>(policy);
                    break;
                case "remove-user-claim":
                    routes.MapRemoveUserClaimApi<IdentityUser<int>>(policy);
                    break;
                case "add-user-claims":
                    routes.MapAddUserClaimsApi<IdentityUser<int>>(policy);
                    break;
                case "remove-user-claims":
                    routes.MapRemoveUserClaimsApi<IdentityUser<int>>(policy);
                    break;
                case "add-user-roles":
                    routes.MapAddUserRolesApi<IdentityUser<int>, IdentityRole<int>>(policy);
                    break;
                case "remove-user-roles":
                    routes.MapRemoveUserRolesApi<IdentityUser<int>>(policy);
                    break;
                case "add-user-role":
                    routes.MapAddUserRoleApi<IdentityUser<int>, IdentityRole<int>>(policy);
                    break;
                case "remove-user-role":
                    routes.MapRemoveUserRoleApi<IdentityUser<int>>(policy);
                    break;
                case "role-by-id":
                    routes.MapRoleByIdApi<IdentityRole<int>>(policy);
                    break;
                case "role-by-name":
                    routes.MapRoleByNameApi<IdentityRole<int>>(policy);
                    break;
                case "role-list":
                    routes.MapRoleListApi<IdentityRole<int>>(policy);
                    break;
                case "create-role":
                    routes.MapCreateRoleApi<IdentityRole<int>>(policy);
                    break;
                case "update-role":
                    routes.MapUpdateRoleApi<IdentityRole<int>>(policy);
                    break;
                case "delete-role":
                    routes.MapDeleteRoleApi<IdentityRole<int>>(policy);
                    break;
                case "add-role-claim":
                    routes.MapAddRoleClaimApi<IdentityRole<int>>(policy);
                    break;
                case "remove-role-claim":
                    routes.MapRemoveRoleClaimApi<IdentityRole<int>>(policy);
                    break;
                case "admin-two-factor":
                    routes.MapAdminTwoFactorApi<IdentityUser<int>>(policy);
                    break;
                case "admin-email":
                    routes.MapUpdateUserEmailApi<IdentityUser<int>>(policy);
                    break;
                case "user-claim-get":
                    routes.MapUserClaimGetApi<IdentityUser<int>>(policy);
                    break;
                case "user-role-get":
                    routes.MapUserRoleGetApi<IdentityUser<int>>(policy);
                    break;
                case "role-claim-get":
                    routes.MapRoleClaimGetApi<IdentityRole<int>>(policy);
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(map));
            }
        }

        private static string Join(IEnumerable<string> lines) => string.Join("\n", lines.Order(StringComparer.Ordinal));

        private static void Map(IEndpointRouteBuilder routes, string map) {
            switch(map) {
                case "authentication":
                    routes.MapAuthenticationApi<IdentityUser<int>, UserDto, int>();
                    break;
                case "registration":
                    routes.MapRegistrationApi<IdentityUser<int>, UserDto, int>();
                    break;
                case "verification":
                    routes.MapVerificationApi<IdentityUser<int>, UserDto, int>();
                    break;
                case "admin-user":
                    routes.MapAdminUserApi<IdentityUser<int>, UserDto, int>();
                    break;
                case "admin-user-create-only":
                    routes.MapAdminUserApi<IdentityUser<int>, UserDto, int>(mapTwoFactorReset: false, mapSessionRevocation: false);
                    break;
                case "account":
                    routes.MapAccountManagementApi<IdentityUser<int>, UserDto, int>();
                    break;
                case "account-without-password":
                    routes.MapAccountManagementApi<IdentityUser<int>, UserDto, int>(mapChangePassword: false, mapAddPassword: false);
                    break;
                case "password-recovery":
                    routes.MapPasswordRecoveryApi<IdentityUser<int>, int>();
                    break;
                case "session":
                    routes.MapSessionApi<IdentityUser<int>, int>();
                    break;
                case "email-change":
                    routes.MapUpdateEmailApi<IdentityUser<int>, int>();
                    break;
                case "admin-email":
                    routes.MapUpdateUserEmailApi<IdentityUser<int>>();
                    break;
                case "admin-two-factor":
                    routes.MapAdminTwoFactorApi<IdentityUser<int>>();
                    break;
                case "user-get":
                    routes.MapUserGetApi<IdentityUser<int>, UserDto>();
                    break;
                case "user-claim-get":
                    routes.MapUserClaimGetApi<IdentityUser<int>>();
                    break;
                case "user-claim-manage":
                    routes.MapUserClaimManageApi<IdentityUser<int>>();
                    break;
                case "user-role-get":
                    routes.MapUserRoleGetApi<IdentityUser<int>>();
                    break;
                case "user-role-manage":
                    routes.MapUserRoleManageApi<IdentityUser<int>, IdentityRole<int>>();
                    break;
                case "role-get":
                    routes.MapRoleGetApi<IdentityRole<int>>();
                    break;
                case "role-manage":
                    routes.MapRoleManageApi<IdentityRole<int>>();
                    break;
                case "role-claim-get":
                    routes.MapRoleClaimGetApi<IdentityRole<int>>();
                    break;
                case "role-claim-manage":
                    routes.MapRoleClaimManageApi<IdentityRole<int>>();
                    break;
                case "password-login":
                    routes.MapPasswordLoginApi<IdentityUser<int>, UserDto, int>();
                    break;
                case "external-login":
                    routes.MapExternalLoginApi<IdentityUser<int>, UserDto, int>();
                    break;
                case "two-factor-login":
                    routes.MapTwoFactorLoginApi<IdentityUser<int>, UserDto, int>();
                    break;
                case "two-factor-send":
                    routes.MapTwoFactorSendApi<IdentityUser<int>>();
                    break;
                case "get-account":
                    routes.MapGetAccountApi<IdentityUser<int>, UserDto>();
                    break;
                case "change-password":
                    routes.MapChangePasswordApi<IdentityUser<int>, int>();
                    break;
                case "add-password":
                    routes.MapAddPasswordApi<IdentityUser<int>, int>();
                    break;
                case "list-external-logins":
                    routes.MapListExternalLoginsApi<IdentityUser<int>>();
                    break;
                case "link-external-login":
                    routes.MapLinkExternalLoginApi<IdentityUser<int>>();
                    break;
                case "unlink-external-login":
                    routes.MapUnlinkExternalLoginApi<IdentityUser<int>>();
                    break;
                case "get-two-factor":
                    routes.MapGetTwoFactorApi<IdentityUser<int>>();
                    break;
                case "two-factor-setup":
                    routes.MapTwoFactorSetupApi<IdentityUser<int>>();
                    break;
                case "two-factor-confirm":
                    routes.MapTwoFactorConfirmApi<IdentityUser<int>>();
                    break;
                case "two-factor-disable":
                    routes.MapTwoFactorDisableApi<IdentityUser<int>>();
                    break;
                case "forgot-password":
                    routes.MapForgotPasswordApi<IdentityUser<int>, int>();
                    break;
                case "reset-password":
                    routes.MapResetPasswordApi<IdentityUser<int>, int>();
                    break;
                case "verify-registration":
                    routes.MapVerifyRegistrationApi<IdentityUser<int>, UserDto, int>();
                    break;
                case "resend-registration":
                    routes.MapResendRegistrationApi<IdentityUser<int>, int>();
                    break;
                case "refresh":
                    routes.MapRefreshApi<IdentityUser<int>, int>();
                    break;
                case "logout":
                    routes.MapLogoutApi<IdentityUser<int>, int>();
                    break;
                case "logout-all":
                    routes.MapLogoutAllApi<IdentityUser<int>, int>();
                    break;
                case "start-email-change":
                    routes.MapStartEmailChangeApi<IdentityUser<int>, int>();
                    break;
                case "verify-email-change":
                    routes.MapVerifyEmailChangeApi<IdentityUser<int>, int>();
                    break;
                case "resend-email-change":
                    routes.MapResendEmailChangeApi<IdentityUser<int>, int>();
                    break;
                case "admin-create-user":
                    routes.MapAdminCreateUserApi<IdentityUser<int>, UserDto, int>();
                    break;
                case "admin-session":
                    routes.MapAdminSessionApi<IdentityUser<int>>();
                    break;
                case "user-by-id":
                    routes.MapUserByIdApi<IdentityUser<int>, UserDto>();
                    break;
                case "user-by-name":
                    routes.MapUserByNameApi<IdentityUser<int>, UserDto>();
                    break;
                case "add-user-claim":
                    routes.MapAddUserClaimApi<IdentityUser<int>>();
                    break;
                case "remove-user-claim":
                    routes.MapRemoveUserClaimApi<IdentityUser<int>>();
                    break;
                case "add-user-claims":
                    routes.MapAddUserClaimsApi<IdentityUser<int>>();
                    break;
                case "remove-user-claims":
                    routes.MapRemoveUserClaimsApi<IdentityUser<int>>();
                    break;
                case "add-user-roles":
                    routes.MapAddUserRolesApi<IdentityUser<int>, IdentityRole<int>>();
                    break;
                case "remove-user-roles":
                    routes.MapRemoveUserRolesApi<IdentityUser<int>>();
                    break;
                case "add-user-role":
                    routes.MapAddUserRoleApi<IdentityUser<int>, IdentityRole<int>>();
                    break;
                case "remove-user-role":
                    routes.MapRemoveUserRoleApi<IdentityUser<int>>();
                    break;
                case "role-by-id":
                    routes.MapRoleByIdApi<IdentityRole<int>>();
                    break;
                case "role-by-name":
                    routes.MapRoleByNameApi<IdentityRole<int>>();
                    break;
                case "role-list":
                    routes.MapRoleListApi<IdentityRole<int>>();
                    break;
                case "create-role":
                    routes.MapCreateRoleApi<IdentityRole<int>>();
                    break;
                case "update-role":
                    routes.MapUpdateRoleApi<IdentityRole<int>>();
                    break;
                case "delete-role":
                    routes.MapDeleteRoleApi<IdentityRole<int>>();
                    break;
                case "add-role-claim":
                    routes.MapAddRoleClaimApi<IdentityRole<int>>();
                    break;
                case "remove-role-claim":
                    routes.MapRemoveRoleClaimApi<IdentityRole<int>>();
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(map));
            }
        }

        private static async Task<string> Describe(RouteEndpoint endpoint, IServiceProvider services, RecordingLimiter limiter) {
            var method = Assert.Single(endpoint.Metadata.GetMetadata<HttpMethodMetadata>().HttpMethods);
            var route = endpoint.RoutePattern.RawText.Trim('/');
            var name = endpoint.Metadata.GetMetadata<IEndpointNameMetadata>()?.EndpointName ?? "-";
            var tags = string.Join(",", endpoint.Metadata.GetMetadata<ITagsMetadata>()?.Tags ?? ["-"]);
            var access = endpoint.Metadata.GetMetadata<IAllowAnonymous>() != null
                ? "anon"
                : string.Join(",", endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>().Select(Access).Distinct());
            var codes = string.Join(",", endpoint.Metadata.GetOrderedMetadata<IProducesResponseTypeMetadata>()
                .Select(metadata => metadata.StatusCode).Distinct().Order());

            // The origin check and the rate limiter both run before the handler's own work, so calling the endpoint shows them.
            var forged = await Invoke(endpoint, services, method, untrustedOrigin);
            var origin = forged.Contains("forbidden_origin", StringComparison.Ordinal) ? "origin" : "-";

            limiter.Policies.Clear();
            await Invoke(endpoint, services, method, ownOrigin);
            var limit = limiter.Policies.Count == 0 ? "-" : string.Join(",", limiter.Policies);
            Assert.Equal(limit, endpoint.Metadata.GetMetadata<EnableRateLimitingAttribute>()?.PolicyName ?? "-");

            return $"{method} {(route.Length == 0 ? "/" : route)} | {name} | {tags} | {access} | {origin} | {limit} | {codes}";
        }

        private static string Access(IAuthorizeData data) =>
            data.Policy != null ? "policy:" + data.Policy
            : data.Roles != null ? "role:" + data.Roles
            : "user";

        private static async Task<string> Invoke(RouteEndpoint endpoint,
                                                 IServiceProvider services,
                                                 string method,
                                                 string origin) {
            var context = new DefaultHttpContext { RequestServices = services };
            context.Request.Method = method;
            context.Request.Scheme = "https";
            context.Request.Host = new HostString("api.example.test");
            context.Request.Headers.Origin = origin;
            foreach(var key in new[] { "userId", "roleId", "roleName", "method" })
                context.Request.RouteValues[key] = "1";
            if(method != "GET") {
                var body = Encoding.UTF8.GetBytes("{}");
                context.Request.ContentType = "application/json";
                context.Request.Body = new MemoryStream(body);
                context.Request.ContentLength = body.Length;
                context.Features.Set<IHttpRequestBodyDetectionFeature>(new BodyDetectionFeature());
            }
            context.SetEndpoint(endpoint);
            await using var response = new MemoryStream();
            context.Response.Body = response;

            try {
                await endpoint.RequestDelegate(context);
            }
            catch(Exception) {
                // A handler without an origin check or rate limit runs against empty mocks; what it does there is not recorded.
            }

            return Encoding.UTF8.GetString(response.ToArray());
        }

        private static ServiceProvider CreateServices(IAuthenticationRateLimiter limiter) {
            var services = new ServiceCollection();
            services.AddLogging().AddProblemDetails();
            services.AddAuthorization(options => options.AddPolicy("Support", policy => policy.RequireRole("SupportRole")));
            new RuntimeAppsAuthenticationBuilder<IdentityUser<int>, IdentityRole<int>, int>(new AuthenticationBuilder(services))
                .AddCookieAuthenticationSessionIssuer()
                .UseAspNetCoreRateLimiting();
            // The real issuer needs a whole authentication stack; mapping only needs one to be registered.
            services.RemoveAll<IAuthenticationSessionIssuer<IdentityUser<int>>>();
            services.AddSingleton(Mock.Of<IAuthenticationSessionIssuer<IdentityUser<int>>>());
            services.AddSingleton(limiter);
            // Only checked for registration while mapping password recovery, never resolved here.
            services.AddSingleton<UserManager<IdentityUser<int>>>(_ => null);

            services.AddSingleton(Mock.Of<IUserManager<IdentityUser<int>>>())
                .AddSingleton(Mock.Of<IUserPasswordManager<IdentityUser<int>>>())
                .AddSingleton(Mock.Of<IUserRoleManager<IdentityUser<int>>>())
                .AddSingleton(Mock.Of<IUserClaimManager<IdentityUser<int>>>())
                .AddSingleton(Mock.Of<IRoleManager<IdentityRole<int>>>())
                .AddSingleton(Mock.Of<IUserMapper<IdentityUser<int>, UserDto>>())
                .AddSingleton(Mock.Of<IUserClaimsPrincipalFactory<IdentityUser<int>>>())
                .AddSingleton(Mock.Of<IUserAccountService<IdentityUser<int>>>())
                .AddSingleton(Mock.Of<IExternalLoginProvider<IdentityUser<int>>>())
                .AddSingleton(Mock.Of<IExternalLoginService<IdentityUser<int>>>())
                .AddSingleton(Mock.Of<ITwoFactorLoginService<IdentityUser<int>>>())
                .AddSingleton(Mock.Of<ITwoFactorManagementService<IdentityUser<int>>>())
                .AddSingleton(Mock.Of<IRegistrationService<IdentityUser<int>, int>>())
                .AddSingleton(Mock.Of<IVerificationWorkflowService<IdentityUser<int>, int>>())
                .AddSingleton(Mock.Of<IVerificationRequestStore<int>>())
                .AddSingleton(Mock.Of<IVerificationSender<IdentityUser<int>, int>>())
                .AddSingleton(Mock.Of<IForgotPasswordService<IdentityUser<int>, int>>())
                .AddSingleton(Mock.Of<IForgotPasswordVerificationWorkflow<IdentityUser<int>, int>>())
                .AddSingleton(Mock.Of<IEmailChangeService<IdentityUser<int>>>())
                .AddSingleton(Mock.Of<IRefreshTokenService<int>>())
                .AddSingleton(Mock.Of<ISessionRevocationService<IdentityUser<int>>>());
            return services.BuildServiceProvider();
        }

        public sealed class UserDto { }

        private sealed class RecordingLimiter: IAuthenticationRateLimiter {
            public List<string> Policies { get; } = [];

            public ValueTask<AuthenticationRateLimitResult> AcquireAsync(AuthenticationRateLimitRequest request, CancellationToken cancellationToken = default) {
                Policies.Add(request.Policy);
                return new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Rejected());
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
    }
}
