using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using RuntimeApps.Authentication.Endpoints.Common;
using RuntimeApps.Authentication.Endpoints.Security;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;
namespace RuntimeApps.Authentication.Endpoints.Users {
    public static class UserRoleApiEndpointRouteBuilderExtensions {
        /// <summary>Maps the endpoint that lists a user's roles.</summary>
        /// <param name="authorizationPolicy">
        /// Name of the authorization policy for these endpoints. When omitted, the caller must be in the <c>Administrator</c> role.
        /// Authorization on a parent group still applies in addition.
        /// </param>
        public static IEndpointRouteBuilder MapUserRoleGetApi<TUser>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class {
            var routeGroup = endpoints.MapGroup("").RequireAdministratorOrPolicy(authorizationPolicy);

            routeGroup.MapGet("{userId}/Role", async Task<IResult> ([FromRoute] string userId, IUserManager<TUser> userManager, IUserRoleManager<TUser> roleManager, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return UserNotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await roleManager.GetRolesAsync(user);
                cancellationToken.ThrowIfCancellationRequested();
                return TypedResults.Ok(result);
            }).WithTags("User roles").WithSummary("List the roles of a user").Produces<IList<string>>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        /// <summary>Maps the endpoints that add and remove a user's roles.</summary>
        /// <typeparam name="TUser">The user type.</typeparam>
        /// <typeparam name="TRole">
        /// The role type. Adding a role first checks through <c>IRoleManager&lt;TRole&gt;</c> that every named role exists, and answers
        /// <c>400</c> <c>InvalidRoles</c> without changing anything when one does not.
        /// </typeparam>
        /// <param name="authorizationPolicy">
        /// Name of the authorization policy for these endpoints. When omitted, the caller must be in the <c>Administrator</c> role.
        /// Authorization on a parent group still applies in addition.
        /// </param>
        /// <remarks>Call one of <c>MapAddUserRolesApi</c>, <c>MapRemoveUserRolesApi</c>, <c>MapAddUserRoleApi</c> or <c>MapRemoveUserRoleApi</c> instead to expose only some of these endpoints.</remarks>
        public static IEndpointRouteBuilder MapUserRoleManageApi<TUser, TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class
            where TRole : class {
            endpoints.MapAddUserRolesApi<TUser, TRole>(authorizationPolicy);
            endpoints.MapRemoveUserRolesApi<TUser>(authorizationPolicy);
            endpoints.MapAddUserRoleApi<TUser, TRole>(authorizationPolicy);
            endpoints.MapRemoveUserRoleApi<TUser>(authorizationPolicy);
            return endpoints;
        }

        /// <summary>Maps <c>POST {userId}/Role</c>, which adds roles to a user. Every role must exist.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapAddUserRolesApi<TUser, TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class
            where TRole : class {
            endpoints.RequireServices("User role", typeof(IUserManager<TUser>), typeof(IUserRoleManager<TUser>), typeof(IRoleManager<TRole>));
            var routeGroup = endpoints.MapAdministratorChangeGroup(authorizationPolicy);

            routeGroup.MapPost("{userId}/Role", async Task<IResult> ([FromRoute] string userId, [FromBody] UserRolesRequest request, IUserManager<TUser> userManager, IUserRoleManager<TUser> roleManager, IRoleManager<TRole> roleStore, CancellationToken cancellationToken, [FromServices] ISessionRevocationService<TUser> sessionRevocationService = null, [FromServices] IAuthenticationEventPublisher events = null) => {
                if(!HasValidRoles(request?.Roles))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidRoles", "Provide at least one non-empty role name.");
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return UserNotFound();

                // Check every name before the first write, so an unknown role cannot cause a partial assignment or an Identity exception.
                if(!await AllRolesExistAsync(roleStore, request.Roles, cancellationToken))
                    return UnknownRoles();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await roleManager.AddToRolesAsync(user, request.Roles);
                if(!result.Succeeded)
                    return result.CreatePublicError();

                foreach(var role in request.Roles.Distinct())
                    await events.PublishForAsync(new RoleAssigned(role), userId);
                if(sessionRevocationService != null)
                    await sessionRevocationService.InvalidateAccessTokensAsync(user, SessionRevocationReasons.RolesChanged, CancellationToken.None);

                return TypedResults.Ok();
            }).WithTags("User roles").WithSummary("Add several roles to a user").Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        /// <summary>Maps <c>DELETE {userId}/Role</c>, which removes roles from a user.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapRemoveUserRolesApi<TUser>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class {
            endpoints.RequireServices("User role", typeof(IUserManager<TUser>), typeof(IUserRoleManager<TUser>));
            var routeGroup = endpoints.MapAdministratorChangeGroup(authorizationPolicy);

            routeGroup.MapDelete("{userId}/Role", async Task<IResult> ([FromRoute] string userId, [FromBody] UserRolesRequest request, IUserManager<TUser> userManager, IUserRoleManager<TUser> roleManager, CancellationToken cancellationToken, [FromServices] ISessionRevocationService<TUser> sessionRevocationService = null, [FromServices] IAuthenticationEventPublisher events = null) => {
                if(!HasValidRoles(request?.Roles))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidRoles", "Provide at least one non-empty role name.");
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return UserNotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await roleManager.RemoveFromRolesAsync(user, request.Roles);
                if(!result.Succeeded)
                    return result.CreatePublicError();

                foreach(var role in request.Roles.Distinct())
                    await events.PublishForAsync(new RoleRemoved(role), userId);
                if(sessionRevocationService != null)
                    await sessionRevocationService.InvalidateAccessTokensAsync(user, SessionRevocationReasons.RolesChanged, CancellationToken.None);

                return TypedResults.Ok();
            }).WithTags("User roles").WithSummary("Remove several roles from a user").Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        /// <summary>Maps <c>POST {userId}/Role/{roleName}</c>, which adds one existing role to a user.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapAddUserRoleApi<TUser, TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class
            where TRole : class {
            endpoints.RequireServices("User role", typeof(IUserManager<TUser>), typeof(IUserRoleManager<TUser>), typeof(IRoleManager<TRole>));
            var routeGroup = endpoints.MapAdministratorChangeGroup(authorizationPolicy);

            routeGroup.MapPost("{userId}/Role/{roleName}", async Task<IResult> ([FromRoute] string userId, [FromRoute] string roleName, IUserManager<TUser> userManager, IUserRoleManager<TUser> roleManager, IRoleManager<TRole> roleStore, CancellationToken cancellationToken, [FromServices] ISessionRevocationService<TUser> sessionRevocationService = null, [FromServices] IAuthenticationEventPublisher events = null) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return UserNotFound();

                if(!await AllRolesExistAsync(roleStore, [roleName], cancellationToken))
                    return UnknownRoles();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await roleManager.AddToRoleAsync(user, roleName);
                if(!result.Succeeded)
                    return result.CreatePublicError();

                await events.PublishForAsync(new RoleAssigned(roleName), userId);
                if(sessionRevocationService != null)
                    await sessionRevocationService.InvalidateAccessTokensAsync(user, SessionRevocationReasons.RolesChanged, CancellationToken.None);

                return TypedResults.Ok();
            }).WithTags("User roles").WithSummary("Add a role to a user").Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        /// <summary>Maps <c>DELETE {userId}/Role/{roleName}</c>, which removes one role from a user.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapRemoveUserRoleApi<TUser>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class {
            endpoints.RequireServices("User role", typeof(IUserManager<TUser>), typeof(IUserRoleManager<TUser>));
            var routeGroup = endpoints.MapAdministratorChangeGroup(authorizationPolicy);

            routeGroup.MapDelete("{userId}/Role/{roleName}", async Task<IResult> ([FromRoute] string userId, [FromRoute] string roleName, IUserManager<TUser> userManager, IUserRoleManager<TUser> roleManager, CancellationToken cancellationToken, [FromServices] ISessionRevocationService<TUser> sessionRevocationService = null, [FromServices] IAuthenticationEventPublisher events = null) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return UserNotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await roleManager.RemoveFromRoleAsync(user, roleName);
                if(!result.Succeeded)
                    return result.CreatePublicError();

                await events.PublishForAsync(new RoleRemoved(roleName), userId);
                if(sessionRevocationService != null)
                    await sessionRevocationService.InvalidateAccessTokensAsync(user, SessionRevocationReasons.RolesChanged, CancellationToken.None);

                return TypedResults.Ok();
            }).WithTags("User roles").WithSummary("Remove a role from a user").Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        private static IResult UserNotFound() => TypedResults.NotFound();

        private static IResult UnknownRoles() =>
            ValidationProblemFactory.CreateValidationProblem("InvalidRoles", "One or more of the roles do not exist.");

        private static async Task<bool> AllRolesExistAsync<TRole>(IRoleManager<TRole> roleStore, IEnumerable<string> roleNames, CancellationToken cancellationToken) where TRole : class {
            foreach(var roleName in roleNames.Distinct(StringComparer.Ordinal)) {
                cancellationToken.ThrowIfCancellationRequested();
                if(string.IsNullOrWhiteSpace(roleName) || !await roleStore.RoleExistsAsync(roleName))
                    return false;
            }
            return true;
        }

        private static bool HasValidRoles(IReadOnlyCollection<string> roles) =>
            roles is { Count: > 0 } && roles.All(role => !string.IsNullOrWhiteSpace(role));
    }
}
