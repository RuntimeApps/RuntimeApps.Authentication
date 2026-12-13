using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using RuntimeApps.Authentication.Endpoints.Common;
using RuntimeApps.Authentication.Endpoints.Roles.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;
namespace RuntimeApps.Authentication.Endpoints.Roles {
    public static class RoleApiEndpointRouteBuilderExtensions {
        /// <summary>Maps the role lookup and list endpoints.</summary>
        /// <param name="authorizationPolicy">
        /// Name of the authorization policy for these endpoints. When omitted, the caller must be in the <c>Administrator</c> role.
        /// Authorization on a parent group still applies in addition.
        /// </param>
        /// <remarks>Call one of <c>MapRoleByIdApi</c>, <c>MapRoleByNameApi</c> or <c>MapRoleListApi</c> instead to expose only some of these endpoints.</remarks>
        public static IEndpointRouteBuilder MapRoleGetApi<TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TRole : class {
            endpoints.MapRoleByIdApi<TRole>(authorizationPolicy);
            endpoints.MapRoleByNameApi<TRole>(authorizationPolicy);
            endpoints.MapRoleListApi<TRole>(authorizationPolicy);
            return endpoints;
        }

        /// <summary>Maps the endpoints that create, update and delete roles.</summary>
        /// <param name="authorizationPolicy">
        /// Name of the authorization policy for these endpoints. When omitted, the caller must be in the <c>Administrator</c> role.
        /// Authorization on a parent group still applies in addition.
        /// </param>
        /// <remarks>Call one of <c>MapCreateRoleApi</c>, <c>MapUpdateRoleApi</c> or <c>MapDeleteRoleApi</c> instead to expose only some of these endpoints.</remarks>
        public static IEndpointRouteBuilder MapRoleManageApi<TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TRole : class {
            endpoints.MapCreateRoleApi<TRole>(authorizationPolicy);
            endpoints.MapUpdateRoleApi<TRole>(authorizationPolicy);
            endpoints.MapDeleteRoleApi<TRole>(authorizationPolicy);
            return endpoints;
        }

        /// <summary>Maps <c>GET {roleId}</c>, which looks a role up by id.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapRoleByIdApi<TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TRole : class {
            endpoints.RequireServices("Role", typeof(IRoleManager<TRole>));
            var routeGroup = endpoints.MapAdministratorGroup(authorizationPolicy);

            routeGroup.MapGet("{roleId}", async Task<IResult> ([FromRoute] string roleId, IRoleManager<TRole> roleManager, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var role = await roleManager.FindByIdAsync(roleId);
                cancellationToken.ThrowIfCancellationRequested();
                return role == null ? TypedResults.NotFound() : TypedResults.Ok(role);
            }).WithTags("Roles").WithSummary("Get a role by id").Produces<TRole>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        /// <summary>Maps <c>GET name/{roleName}</c>, which looks a role up by name.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapRoleByNameApi<TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TRole : class {
            endpoints.RequireServices("Role", typeof(IRoleManager<TRole>));
            var routeGroup = endpoints.MapAdministratorGroup(authorizationPolicy);

            routeGroup.MapGet("name/{roleName}", async Task<IResult> ([FromRoute] string roleName, IRoleManager<TRole> roleManager, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var role = await roleManager.FindByNameAsync(roleName);
                cancellationToken.ThrowIfCancellationRequested();
                return role == null ? TypedResults.NotFound() : TypedResults.Ok(role);
            }).WithTags("Roles").WithSummary("Get a role by name").Produces<TRole>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        /// <summary>Maps <c>GET</c> on the group root, which lists the roles.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapRoleListApi<TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TRole : class {
            endpoints.RequireServices("Role", typeof(IRoleManager<TRole>));
            var routeGroup = endpoints.MapAdministratorGroup(authorizationPolicy);

            routeGroup.MapGet("/", IEnumerable<TRole> (IRoleManager<TRole> roleManager, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                return roleManager.Roles.ToList();
            }).WithTags("Roles").WithSummary("List roles").Produces<IEnumerable<TRole>>(StatusCodes.Status200OK);

            return endpoints;
        }

        /// <summary>Maps <c>POST</c> on the group root, which creates a role.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapCreateRoleApi<TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TRole : class {
            endpoints.RequireServices("Role", typeof(IRoleManager<TRole>));
            var routeGroup = endpoints.MapAdministratorChangeGroup(authorizationPolicy);

            routeGroup.MapPost("/", async Task<IResult> ([FromBody] RoleRequest<TRole> request, IRoleManager<TRole> roleManager, CancellationToken cancellationToken) => {
                if(request?.Role == null)
                    return ValidationProblemFactory.CreateValidationProblem("InvalidRole", "Role is required.");
                cancellationToken.ThrowIfCancellationRequested();
                var result = await roleManager.CreateAsync(request.Role);
                if(!result.Succeeded)
                    return result.CreatePublicError();

                return TypedResults.Ok();
            }).WithTags("Roles").WithSummary("Create a role").Produces(StatusCodes.Status200OK)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest);

            return endpoints;
        }

        /// <summary>Maps <c>PUT</c> on the group root, which updates a role.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapUpdateRoleApi<TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TRole : class {
            endpoints.RequireServices("Role", typeof(IRoleManager<TRole>));
            var routeGroup = endpoints.MapAdministratorChangeGroup(authorizationPolicy);

            routeGroup.MapPut("/", async Task<IResult> ([FromBody] RoleRequest<TRole> request, IRoleManager<TRole> roleManager, CancellationToken cancellationToken) => {
                if(request?.Role == null)
                    return ValidationProblemFactory.CreateValidationProblem("InvalidRole", "Role is required.");
                cancellationToken.ThrowIfCancellationRequested();
                var result = await roleManager.UpdateAsync(request.Role);
                if(!result.Succeeded)
                    return result.CreatePublicError();

                return TypedResults.Ok();
            }).WithTags("Roles").WithSummary("Update a role").Produces(StatusCodes.Status200OK)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest);

            return endpoints;
        }

        /// <summary>Maps <c>DELETE {roleId}</c>, which deletes a role.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapDeleteRoleApi<TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TRole : class {
            endpoints.RequireServices("Role", typeof(IRoleManager<TRole>));
            var routeGroup = endpoints.MapAdministratorChangeGroup(authorizationPolicy);

            routeGroup.MapDelete("{roleId}", async Task<IResult> ([FromRoute] string roleId, IRoleManager<TRole> roleManager, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var role = await roleManager.FindByIdAsync(roleId);
                if(role == null)
                    return TypedResults.NotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await roleManager.DeleteAsync(role);
                if(!result.Succeeded)
                    return result.CreatePublicError();

                return TypedResults.Ok();
            }).WithTags("Roles").WithSummary("Delete a role").Produces(StatusCodes.Status200OK)
              .Produces(StatusCodes.Status404NotFound)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest);

            return endpoints;
        }
    }
}
