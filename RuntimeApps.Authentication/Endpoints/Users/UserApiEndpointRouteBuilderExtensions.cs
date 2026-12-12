using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using RuntimeApps.Authentication.Endpoints.Security;
using RuntimeApps.Authentication.Identity.Contracts;
namespace RuntimeApps.Authentication.Endpoints.Users {
    public static class UserApiEndpointRouteBuilderExtensions {
        /// <summary>Maps the user lookup endpoints (by id and by user name).</summary>
        /// <param name="authorizationPolicy">
        /// Name of the authorization policy for these endpoints. When omitted, the caller must be in the <c>Administrator</c> role.
        /// Authorization on a parent group still applies in addition.
        /// </param>
        public static IEndpointRouteBuilder MapUserGetApi<TUser, TUserDto>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class
            where TUserDto : class {
            var routeGroup = endpoints.MapGroup("").RequireAdministratorOrPolicy(authorizationPolicy);

            routeGroup.MapGet("{userId}", async Task<IResult> ([FromRoute] string userId, IUserManager<TUser> userManager, [FromServices] IUserMapper<TUser, TUserDto> mapper, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                cancellationToken.ThrowIfCancellationRequested();
                return user != default ? TypedResults.Ok(mapper.ToDto(user)) : TypedResults.NotFound();
            }).Produces<TUserDto>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status404NotFound);

            routeGroup.MapGet("/", async Task<IResult> ([FromQuery] string userName, IUserManager<TUser> userManager, [FromServices] IUserMapper<TUser, TUserDto> mapper, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByNameAsync(userName);
                cancellationToken.ThrowIfCancellationRequested();
                return user != default ? TypedResults.Ok(mapper.ToDto(user)) : TypedResults.NotFound();
            }).Produces<TUserDto>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

    }
}
