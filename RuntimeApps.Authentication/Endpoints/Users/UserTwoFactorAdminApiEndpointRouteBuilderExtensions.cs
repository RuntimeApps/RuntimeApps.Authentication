using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;

namespace RuntimeApps.Authentication.Endpoints.Users;

public static class UserTwoFactorAdminApiEndpointRouteBuilderExtensions {
    /// <summary>
    /// Maps the administrative two-factor endpoints: <c>DELETE {userId}/two-factor</c> removes the second factor from
    /// another user's account (two-factor off, every method's enrollment cleared, refresh tokens revoked). It returns
    /// 204 on success (also when the account had no two-factor) and 404 for an unknown user, and never returns a token or secret.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>These endpoints carry no authorization of their own and are never mapped automatically by <c>AddTwoFactor</c>.</b>
    /// Anyone who can reach them can strip two-factor from any account, so map them only on a route group that requires
    /// an administrator role or policy:
    /// </para>
    /// <code>
    /// app.MapGroup("api/user")
    ///    .RequireAuthorization(config => config.RequireRole("Administrator"))   // or a policy
    ///    .MapUserTwoFactorAdminApi&lt;IdentityUser&lt;int&gt;&gt;();
    /// </code>
    /// <para>
    /// Requires <c>AddTwoFactor</c>; mapping throws at startup when the two-factor services are not registered.
    /// </para>
    /// </remarks>
    public static IEndpointRouteBuilder MapUserTwoFactorAdminApi<TUser>(this IEndpointRouteBuilder endpoints)
        where TUser : class {
        var availability = endpoints.ServiceProvider.GetService<IServiceProviderIsService>();
        if(availability == null || !availability.IsService(typeof(IUserTwoFactorAdminService<TUser>)))
            throw new InvalidOperationException($"Two-factor admin endpoints require these registered services: {nameof(IUserTwoFactorAdminService<TUser>)}. Call AddTwoFactor first.");

        var routeGroup = endpoints.MapGroup("");

        routeGroup.MapDelete("{userId}/two-factor", async Task<IResult> ([FromRoute] string userId, IUserManager<TUser> userManager, IUserTwoFactorAdminService<TUser> twoFactorAdmin, CancellationToken cancellationToken) => {
            cancellationToken.ThrowIfCancellationRequested();
            var user = await userManager.FindByIdAsync(userId);
            if(user == null)
                return TypedResults.NotFound();

            cancellationToken.ThrowIfCancellationRequested();
            var result = await twoFactorAdmin.ResetAsync(user, cancellationToken);
            return result.Succeeded ? TypedResults.NoContent() : result.CreatePublicError();
        }).WithName("UserTwoFactor_Reset").WithTags("User two-factor administration").WithSummary("Remove the second factor from a user's account (administrators only)")
          .Produces(StatusCodes.Status204NoContent)
          .Produces(StatusCodes.Status404NotFound);

        return endpoints;
    }
}
