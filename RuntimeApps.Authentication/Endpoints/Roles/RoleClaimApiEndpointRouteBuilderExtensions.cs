using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using RuntimeApps.Authentication.Endpoints.Common;
using RuntimeApps.Authentication.Endpoints.Security;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;
using RuntimeApps.Authentication.Shared.Models;
namespace RuntimeApps.Authentication.Endpoints.Roles {
    public static class RoleClaimApiEndpointRouteBuilderExtensions {
        /// <summary>Maps the endpoint that lists a role's claims.</summary>
        /// <param name="authorizationPolicy">
        /// Name of the authorization policy for these endpoints. When omitted, the caller must be in the <c>Administrator</c> role.
        /// Authorization on a parent group still applies in addition.
        /// </param>
        public static IEndpointRouteBuilder MapRoleClaimGetApi<TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TRole : class {
            var routeGroup = endpoints.MapGroup("").RequireAdministratorOrPolicy(authorizationPolicy);

            routeGroup.MapGet("{roleId}/Claim", async Task<IResult> ([FromRoute] string roleId, IRoleManager<TRole> roleManager, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var role = await roleManager.FindByIdAsync(roleId);
                if(role == null)
                    return RoleNotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await roleManager.GetClaimsAsync(role);
                cancellationToken.ThrowIfCancellationRequested();
                return TypedResults.Ok<IEnumerable<ClaimDto>>(result.Select(c => new ClaimDto(c)));
            }).WithTags("Role claims").WithSummary("List the claims of a role").Produces<IEnumerable<ClaimDto>>(StatusCodes.Status200OK).Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        /// <summary>Maps the endpoints that add and remove a role's claims.</summary>
        /// <param name="authorizationPolicy">
        /// Name of the authorization policy for these endpoints. When omitted, the caller must be in the <c>Administrator</c> role.
        /// Authorization on a parent group still applies in addition.
        /// </param>
        /// <remarks>Call <c>MapAddRoleClaimApi</c> or <c>MapRemoveRoleClaimApi</c> instead to expose only some of these endpoints.</remarks>
        public static IEndpointRouteBuilder MapRoleClaimManageApi<TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TRole : class {
            endpoints.MapAddRoleClaimApi<TRole>(authorizationPolicy);
            endpoints.MapRemoveRoleClaimApi<TRole>(authorizationPolicy);
            return endpoints;
        }

        /// <summary>Maps <c>POST {roleId}/Claim</c>, which adds a claim to a role.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapAddRoleClaimApi<TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TRole : class {
            endpoints.RequireServices("Role claim", typeof(IRoleManager<TRole>));
            var routeGroup = endpoints.MapAdministratorChangeGroup(authorizationPolicy);

            routeGroup.MapPost("{roleId}/Claim", async Task<IResult> ([FromRoute] string roleId, [FromBody] ClaimDto claim, IRoleManager<TRole> roleManager, CancellationToken cancellationToken) => {
                if(!IsValidClaim(claim))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidClaim", "Claim type and value are required.");
                cancellationToken.ThrowIfCancellationRequested();
                var role = await roleManager.FindByIdAsync(roleId);
                if(role == null)
                    return RoleNotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await roleManager.AddClaimAsync(role, claim.ToClaim());
                if(!result.Succeeded)
                    return result.CreatePublicError();
                return TypedResults.Ok();
            }).WithTags("Role claims").WithSummary("Add a claim to a role").Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        /// <summary>Maps <c>DELETE {roleId}/Claim</c>, which removes a claim from a role.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapRemoveRoleClaimApi<TRole>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TRole : class {
            endpoints.RequireServices("Role claim", typeof(IRoleManager<TRole>));
            var routeGroup = endpoints.MapAdministratorChangeGroup(authorizationPolicy);

            routeGroup.MapDelete("{roleId}/Claim", async Task<IResult> ([FromRoute] string roleId, [FromBody] ClaimDto claim, IRoleManager<TRole> roleManager, CancellationToken cancellationToken) => {
                if(!IsValidClaim(claim))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidClaim", "Claim type and value are required.");
                cancellationToken.ThrowIfCancellationRequested();
                var role = await roleManager.FindByIdAsync(roleId);
                if(role == null)
                    return RoleNotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await roleManager.RemoveClaimAsync(role, claim.ToClaim());
                if(!result.Succeeded)
                    return result.CreatePublicError();
                return TypedResults.Ok();
            }).WithTags("Role claims").WithSummary("Remove a claim from a role").Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        private static IResult RoleNotFound() => TypedResults.NotFound();

        private static bool IsValidClaim(ClaimDto claim) =>
            claim != null && !string.IsNullOrWhiteSpace(claim.Type) && claim.Value != null;
    }
}
