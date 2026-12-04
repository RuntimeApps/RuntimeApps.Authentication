using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.Security;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;

namespace RuntimeApps.Authentication.Endpoints.Users;

public static class AdminTwoFactorApiEndpointRouteBuilderExtensions {
    /// <summary>
    /// Maps the administrator-only two-factor reset: <c>DELETE admin/users/{userId}/two-factor</c> removes the second
    /// factor from another user's account (two-factor off, every method's enrollment cleared, refresh tokens revoked).
    /// It returns 204 on success (also when the account had no two-factor) and 404 for an unknown user, and never
    /// returns a token or secret. Like <c>MapAdminUserApi</c> the group requires the <c>Administrator</c> role, or the
    /// named <paramref name="authorizationPolicy"/>, so it is closed by default.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>MapAdminUserApi</c> already maps this endpoint into its own authorized group when <c>AddTwoFactor</c> is
    /// registered, so most applications do not call this method. Call it only when you disable that
    /// (<c>MapAdminUserApi(..., mapTwoFactorReset: false)</c>) and want the reset under a different route group. Do not
    /// do both: the same route would be mapped twice.
    /// </para>
    /// <para>
    /// Choose the role or policy deliberately: anyone who passes it can strip two-factor from any account, including
    /// other administrators. For example, with a policy registered as
    /// <c>options.AddPolicy("TwoFactorAdmin", policy =&gt; policy.RequireRole("SecurityAdministrator"))</c>:
    /// </para>
    /// <code>
    /// app.MapGroup("api").MapAdminTwoFactorApi&lt;IdentityUser&lt;int&gt;&gt;("TwoFactorAdmin");
    /// </code>
    /// <para>Requires <c>AddTwoFactor</c>; mapping throws at startup when the two-factor services are not registered.</para>
    /// </remarks>
    public static IEndpointRouteBuilder MapAdminTwoFactorApi<TUser>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
        where TUser : class {
        var availability = endpoints.ServiceProvider.GetService<IServiceProviderIsService>();
        if(availability == null ||
           !availability.IsService(typeof(IUserManager<TUser>)) ||
           !availability.IsService(typeof(ITwoFactorManagementService<TUser>)))
            throw new InvalidOperationException("Admin two-factor endpoints require these registered services: IUserManager, ITwoFactorManagementService. Call AddTwoFactor first.");

        var routeGroup = endpoints.MapGroup("admin/users").RequireTrustedOriginInCookieMode(endpoints);
        if(string.IsNullOrWhiteSpace(authorizationPolicy))
            routeGroup.RequireAuthorization(new AuthorizeAttribute { Roles = "Administrator" });
        else
            routeGroup.RequireAuthorization(authorizationPolicy);

        MapTwoFactorReset<TUser>(routeGroup);
        return endpoints;
    }

    /// <summary>Maps the reset endpoint into a group the caller has already protected. Used by <c>MapAdminUserApi</c>.</summary>
    internal static void MapTwoFactorReset<TUser>(IEndpointRouteBuilder authorizedGroup) where TUser : class {
        authorizedGroup.MapDelete("{userId}/two-factor", async Task<IResult> ([FromRoute] string userId, IUserManager<TUser> userManager, ITwoFactorManagementService<TUser> twoFactorAdmin, CancellationToken cancellationToken) => {
            cancellationToken.ThrowIfCancellationRequested();
            var user = await userManager.FindByIdAsync(userId);
            if(user == null)
                return TypedResults.NotFound();

            cancellationToken.ThrowIfCancellationRequested();
            var result = await twoFactorAdmin.ResetAsync(user, cancellationToken);
            return result.Succeeded ? TypedResults.NoContent() : result.CreatePublicError();
        }).WithName("AdminUserTwoFactor_Reset").WithTags("Administrator APIs").WithSummary("Remove the second factor from a user's account (administrators only)")
          .Produces(StatusCodes.Status204NoContent)
          .Produces(StatusCodes.Status401Unauthorized)
          .Produces(StatusCodes.Status403Forbidden)
          .Produces(StatusCodes.Status404NotFound);
    }
}
