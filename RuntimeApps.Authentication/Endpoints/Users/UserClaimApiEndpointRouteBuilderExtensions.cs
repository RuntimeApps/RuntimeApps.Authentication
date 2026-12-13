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
using RuntimeApps.Authentication.Shared.Models;
namespace RuntimeApps.Authentication.Endpoints.Users {
    public static class UserClaimApiEndpointRouteBuilderExtensions {
        /// <summary>Maps the endpoint that lists a user's claims.</summary>
        /// <param name="authorizationPolicy">
        /// Name of the authorization policy for these endpoints. When omitted, the caller must be in the <c>Administrator</c> role.
        /// Authorization on a parent group still applies in addition.
        /// </param>
        public static IEndpointRouteBuilder MapUserClaimGetApi<TUser>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class {
            var routeGroup = endpoints.MapGroup("").RequireAdministratorOrPolicy(authorizationPolicy);

            routeGroup.MapGet("{userId}/claim", async Task<IResult> ([FromRoute] string userId, IUserManager<TUser> userManager, IUserClaimManager<TUser> claimManager, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return UserNotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await claimManager.GetClaimsAsync(user);
                cancellationToken.ThrowIfCancellationRequested();
                return TypedResults.Ok(result?.Select(c => new ClaimDto(c)));
            }).WithTags("User claims").WithSummary("List the claims of a user").Produces<IEnumerable<ClaimDto>>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        /// <summary>Maps the endpoints that add and remove a user's claims.</summary>
        /// <param name="authorizationPolicy">
        /// Name of the authorization policy for these endpoints. When omitted, the caller must be in the <c>Administrator</c> role.
        /// Authorization on a parent group still applies in addition.
        /// </param>
        /// <remarks>Call one of <c>MapAddUserClaimApi</c>, <c>MapRemoveUserClaimApi</c>, <c>MapAddUserClaimsApi</c> or <c>MapRemoveUserClaimsApi</c> instead to expose only some of these endpoints.</remarks>
        public static IEndpointRouteBuilder MapUserClaimManageApi<TUser>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class {
            endpoints.MapAddUserClaimApi<TUser>(authorizationPolicy);
            endpoints.MapRemoveUserClaimApi<TUser>(authorizationPolicy);
            endpoints.MapAddUserClaimsApi<TUser>(authorizationPolicy);
            endpoints.MapRemoveUserClaimsApi<TUser>(authorizationPolicy);
            return endpoints;
        }

        /// <summary>Maps <c>POST {userId}/claim</c>, which adds a claim to a user.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapAddUserClaimApi<TUser>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class {
            endpoints.RequireServices("User claim", typeof(IUserManager<TUser>), typeof(IUserClaimManager<TUser>));
            var routeGroup = endpoints.MapAdministratorChangeGroup(authorizationPolicy);

            routeGroup.MapPost("{userId}/claim", async Task<IResult> ([FromRoute] string userId, [FromBody] ClaimDto claim, IUserManager<TUser> userManager, IUserClaimManager<TUser> claimManager, CancellationToken cancellationToken, [FromServices] ISessionRevocationService<TUser> sessionRevocationService = null, [FromServices] IAuthenticationEventPublisher events = null) => {
                if(!IsValidClaim(claim))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidClaim", "Claim type and value are required.");
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return UserNotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await claimManager.AddClaimAsync(user, claim.ToClaim());
                if(!result.Succeeded)
                    return result.CreatePublicError();

                await events.PublishForAsync(new ClaimAdded(claim.Type), userId);
                if(sessionRevocationService != null)
                    await sessionRevocationService.InvalidateAccessTokensAsync(user, SessionRevocationReasons.ClaimsChanged, CancellationToken.None);

                return TypedResults.Ok();
            }).WithTags("User claims").WithSummary("Add a claim to a user").Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        /// <summary>Maps <c>DELETE {userId}/claim</c>, which removes a claim from a user.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapRemoveUserClaimApi<TUser>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class {
            endpoints.RequireServices("User claim", typeof(IUserManager<TUser>), typeof(IUserClaimManager<TUser>));
            var routeGroup = endpoints.MapAdministratorChangeGroup(authorizationPolicy);

            routeGroup.MapDelete("{userId}/claim", async Task<IResult> ([FromRoute] string userId, [FromBody] ClaimDto claim, IUserManager<TUser> userManager, IUserClaimManager<TUser> claimManager, CancellationToken cancellationToken, [FromServices] ISessionRevocationService<TUser> sessionRevocationService = null, [FromServices] IAuthenticationEventPublisher events = null) => {
                if(!IsValidClaim(claim))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidClaim", "Claim type and value are required.");
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return UserNotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await claimManager.RemoveClaimAsync(user, claim.ToClaim());
                if(!result.Succeeded)
                    return result.CreatePublicError();

                await events.PublishForAsync(new ClaimRemoved(claim.Type), userId);
                if(sessionRevocationService != null)
                    await sessionRevocationService.InvalidateAccessTokensAsync(user, SessionRevocationReasons.ClaimsChanged, CancellationToken.None);

                return TypedResults.Ok();
            }).WithTags("User claims").WithSummary("Remove a claim from a user").Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        /// <summary>Maps <c>POST {userId}/claim/bulk</c>, which adds several claims to a user.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapAddUserClaimsApi<TUser>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class {
            endpoints.RequireServices("User claim", typeof(IUserManager<TUser>), typeof(IUserClaimManager<TUser>));
            var routeGroup = endpoints.MapAdministratorChangeGroup(authorizationPolicy);

            routeGroup.MapPost("{userId}/claim/bulk", async Task<IResult> ([FromRoute] string userId, [FromBody] BulkClaimsRequest request, IUserManager<TUser> userManager, IUserClaimManager<TUser> claimManager, CancellationToken cancellationToken, [FromServices] ISessionRevocationService<TUser> sessionRevocationService = null, [FromServices] IAuthenticationEventPublisher events = null) => {
                if(!HasValidClaims(request?.Claims))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidClaims", "Provide at least one claim with a type and value.");
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return UserNotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await claimManager.AddClaimsAsync(user, request.Claims.Select(c => c.ToClaim()));
                if(!result.Succeeded)
                    return result.CreatePublicError();

                foreach(var type in request.Claims.Select(c => c.Type).Distinct())
                    await events.PublishForAsync(new ClaimAdded(type), userId);
                if(sessionRevocationService != null)
                    await sessionRevocationService.InvalidateAccessTokensAsync(user, SessionRevocationReasons.ClaimsChanged, CancellationToken.None);

                return TypedResults.Ok();
            }).WithTags("User claims").WithSummary("Add several claims to a user").Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        /// <summary>Maps <c>DELETE {userId}/claim/bulk</c>, which removes several claims from a user.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapRemoveUserClaimsApi<TUser>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class {
            endpoints.RequireServices("User claim", typeof(IUserManager<TUser>), typeof(IUserClaimManager<TUser>));
            var routeGroup = endpoints.MapAdministratorChangeGroup(authorizationPolicy);

            routeGroup.MapDelete("{userId}/claim/bulk", async Task<IResult> ([FromRoute] string userId, [FromBody] BulkClaimsRequest request, IUserManager<TUser> userManager, IUserClaimManager<TUser> claimManager, CancellationToken cancellationToken, [FromServices] ISessionRevocationService<TUser> sessionRevocationService = null, [FromServices] IAuthenticationEventPublisher events = null) => {
                if(!HasValidClaims(request?.Claims))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidClaims", "Provide at least one claim with a type and value.");
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return UserNotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await claimManager.RemoveClaimsAsync(user, request.Claims.Select(c => c.ToClaim()));
                if(!result.Succeeded)
                    return result.CreatePublicError();

                foreach(var type in request.Claims.Select(c => c.Type).Distinct())
                    await events.PublishForAsync(new ClaimRemoved(type), userId);
                if(sessionRevocationService != null)
                    await sessionRevocationService.InvalidateAccessTokensAsync(user, SessionRevocationReasons.ClaimsChanged, CancellationToken.None);

                return TypedResults.Ok();
            }).WithTags("User claims").WithSummary("Remove several claims from a user").Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        private static IResult UserNotFound() => TypedResults.NotFound();

        private static bool IsValidClaim(ClaimDto claim) =>
            claim != null && !string.IsNullOrWhiteSpace(claim.Type) && claim.Value != null;

        private static bool HasValidClaims(IReadOnlyCollection<ClaimDto> claims) =>
            claims is { Count: > 0 } && claims.All(IsValidClaim);
    }
}
