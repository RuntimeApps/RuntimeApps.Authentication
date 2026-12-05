using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Endpoints.Security;
using RuntimeApps.Authentication.Shared.Extensions;
using RuntimeApps.Authentication.Shared.Models;
namespace RuntimeApps.Authentication.Endpoints.Users {
    public static class UserClaimApiEndpointRouteBuilderExtensions {
        public static IEndpointRouteBuilder MapUserClaimGetApi<TUser>(this IEndpointRouteBuilder endpoints)
            where TUser : class {
            var routeGroup = endpoints.MapGroup("");

            routeGroup.MapGet("{userId}/claim", async Task<IResult> ([FromRoute] string userId, IUserManager<TUser> userManager, IUserClaimManager<TUser> claimManager, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return UserNotFound();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await claimManager.GetClaimsAsync(user);
                cancellationToken.ThrowIfCancellationRequested();
                return TypedResults.Ok(result?.Select(c => new ClaimDto(c)));
            }).Produces<IEnumerable<ClaimDto>>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }
        public static IEndpointRouteBuilder MapUserClaimManageApi<TUser>(this IEndpointRouteBuilder endpoints)
            where TUser : class => MapUserClaimManageApi<TUser>(endpoints, invalidateAccessTokens: false);

        /// <summary>
        /// Same as <see cref="MapUserClaimManageApi{TUser}(IEndpointRouteBuilder)"/>, and when <paramref name="invalidateAccessTokens"/>
        /// is true a successful change also rotates the user's security stamp. Access tokens and cookie sessions issued before the
        /// change then stop working, so a client has to refresh to receive claims that reflect the new claims; refresh sessions are
        /// kept. Defaults to false, because a rotation also invalidates the user's pending password-reset and email-confirmation tokens.
        /// Without it, claims in an already issued JWT stay in effect until the token expires.
        /// </summary>
        public static IEndpointRouteBuilder MapUserClaimManageApi<TUser>(this IEndpointRouteBuilder endpoints, bool invalidateAccessTokens)
            where TUser : class {
            if(invalidateAccessTokens && endpoints.ServiceProvider.GetService<IServiceProviderIsService>()?.IsService(typeof(ISessionRevocationService<TUser>)) != true)
                throw new InvalidOperationException("Invalidating access tokens requires ISessionRevocationService, which AddRuntimeAppsAuthentication registers.");
            var routeGroup = endpoints.MapGroup("").RequireTrustedOriginInCookieMode(endpoints);

            routeGroup.MapPost("{userId}/claim", async Task<IResult> ([FromRoute] string userId, [FromBody] ClaimDto claim, IUserManager<TUser> userManager, IUserClaimManager<TUser> claimManager, IServiceProvider services, CancellationToken cancellationToken) => {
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
                if(invalidateAccessTokens)
                    await services.GetRequiredService<ISessionRevocationService<TUser>>().InvalidateAccessTokensAsync(user, CancellationToken.None);
                return TypedResults.Ok();
            }).Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            routeGroup.MapDelete("{userId}/claim", async Task<IResult> ([FromRoute] string userId, [FromBody] ClaimDto claim, IUserManager<TUser> userManager, IUserClaimManager<TUser> claimManager, IServiceProvider services, CancellationToken cancellationToken) => {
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
                if(invalidateAccessTokens)
                    await services.GetRequiredService<ISessionRevocationService<TUser>>().InvalidateAccessTokensAsync(user, CancellationToken.None);
                return TypedResults.Ok();
            }).Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            routeGroup.MapPost("{userId}/claim/bulk", async Task<IResult> ([FromRoute] string userId, [FromBody] BulkClaimsRequest request, IUserManager<TUser> userManager, IUserClaimManager<TUser> claimManager, IServiceProvider services, CancellationToken cancellationToken) => {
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
                if(invalidateAccessTokens)
                    await services.GetRequiredService<ISessionRevocationService<TUser>>().InvalidateAccessTokensAsync(user, CancellationToken.None);
                return TypedResults.Ok();
            }).Produces(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status404NotFound);

            routeGroup.MapDelete("{userId}/claim/bulk", async Task<IResult> ([FromRoute] string userId, [FromBody] BulkClaimsRequest request, IUserManager<TUser> userManager, IUserClaimManager<TUser> claimManager, IServiceProvider services, CancellationToken cancellationToken) => {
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
                if(invalidateAccessTokens)
                    await services.GetRequiredService<ISessionRevocationService<TUser>>().InvalidateAccessTokensAsync(user, CancellationToken.None);
                return TypedResults.Ok();
            }).Produces(StatusCodes.Status200OK)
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
