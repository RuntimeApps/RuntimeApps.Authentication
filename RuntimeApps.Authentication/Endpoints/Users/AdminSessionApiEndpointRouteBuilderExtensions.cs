using Microsoft.AspNetCore.Builder;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Endpoints.Users;

internal static class AdminSessionApiEndpointRouteBuilderExtensions {
    /// <summary>
    /// Maps <c>DELETE {userId}/sessions</c> into a group the caller has already protected. It ends every session of the user:
    /// refresh tokens are revoked and the security stamp is rotated, so issued access tokens and cookie sessions stop working
    /// as well. It returns 204 on success (also when the user had no session) and 404 for an unknown user, and never returns
    /// a token. Used by <c>MapAdminUserApi</c>, whose group requires the Administrator role or a named policy.
    /// </summary>
    internal static void MapSessionRevocation<TUser>(IEndpointRouteBuilder authorizedGroup) where TUser : class {
        authorizedGroup.MapDelete("{userId}/sessions", async Task<IResult> ([FromRoute] string userId, IUserManager<TUser> userManager, ISessionRevocationService<TUser> sessionRevocation, CancellationToken cancellationToken) => {
            cancellationToken.ThrowIfCancellationRequested();
            var user = await userManager.FindByIdAsync(userId);
            if(user == null)
                return TypedResults.NotFound();

            cancellationToken.ThrowIfCancellationRequested();
            await sessionRevocation.RevokeAllSessionsAsync(user, SessionRevocationReasons.AdministratorRevoked, cancellationToken);
            return TypedResults.NoContent();
        }).WithName("AdminUserSessions_Revoke").WithTags("Administrator APIs").WithSummary("End every session of a user (administrators only)")
          .Produces(StatusCodes.Status204NoContent)
          .Produces(StatusCodes.Status401Unauthorized)
          .Produces(StatusCodes.Status403Forbidden)
          .Produces(StatusCodes.Status404NotFound);
    }
}
