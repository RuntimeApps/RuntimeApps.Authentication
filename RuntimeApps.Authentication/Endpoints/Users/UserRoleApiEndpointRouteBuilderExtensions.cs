using Microsoft.AspNetCore.Builder;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Endpoints.Security;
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
            }).Produces<IList<string>>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        /// <summary>Maps the endpoints that add and remove a user's roles.</summary>
        /// <param name="authorizationPolicy">
        /// Name of the authorization policy for these endpoints. When omitted, the caller must be in the <c>Administrator</c> role.
        /// Authorization on a parent group still applies in addition.
        /// </param>
        public static IEndpointRouteBuilder MapUserRoleManageApi<TUser>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class {
            var routeGroup = endpoints.MapGroup("").RequireTrustedOriginInCookieMode(endpoints).RequireAdministratorOrPolicy(authorizationPolicy);

            routeGroup.MapPost("{userId}/Role", async Task<IResult> ([FromRoute] string userId, [FromBody] UserRolesRequest request, IUserManager<TUser> userManager, IUserRoleManager<TUser> roleManager, CancellationToken cancellationToken, [FromServices] ISessionRevocationService<TUser> sessionRevocationService = null, [FromServices] IAuthenticationEventPublisher events = null) => {
                if(!HasValidRoles(request?.Roles))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidRoles", "Provide at least one non-empty role name.");
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return UserNotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await roleManager.AddToRolesAsync(user, request.Roles);
                if(!result.Succeeded)
                    return result.CreatePublicError();

                foreach(var role in request.Roles.Distinct())
                    await events.PublishForAsync(new RoleAssigned(role), userId);
                if(sessionRevocationService != null)
                    await sessionRevocationService.InvalidateAccessTokensAsync(user, SessionRevocationReasons.RolesChanged, CancellationToken.None);

                return TypedResults.Ok();
            }).Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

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
            }).Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            routeGroup.MapPost("{userId}/Role/{roleName}", async Task<IResult> ([FromRoute] string userId, [FromRoute] string roleName, IUserManager<TUser> userManager, IUserRoleManager<TUser> roleManager, CancellationToken cancellationToken, [FromServices] ISessionRevocationService<TUser> sessionRevocationService = null, [FromServices] IAuthenticationEventPublisher events = null) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return UserNotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await roleManager.AddToRoleAsync(user, roleName);
                if(!result.Succeeded)
                    return result.CreatePublicError();

                await events.PublishForAsync(new RoleAssigned(roleName), userId);
                if(sessionRevocationService != null)
                    await sessionRevocationService.InvalidateAccessTokensAsync(user, SessionRevocationReasons.RolesChanged, CancellationToken.None);

                return TypedResults.Ok();
            }).Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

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
            }).Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        private static IResult UserNotFound() => TypedResults.NotFound();

        private static bool HasValidRoles(IReadOnlyCollection<string> roles) =>
            roles is { Count: > 0 } && roles.All(role => !string.IsNullOrWhiteSpace(role));

    }
}
