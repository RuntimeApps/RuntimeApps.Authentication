using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.Security;
using RuntimeApps.Authentication.Features.EmailChange.Contracts;
using RuntimeApps.Authentication.Features.EmailChange.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;

namespace RuntimeApps.Authentication.Endpoints.EmailChange;

public static class AdminEmailChangeApiEndpointRouteBuilderExtensions {
    /// <summary>
    /// Maps the administrator-only email change: <c>PUT admin/users/{userId}/email</c> with <c>{ "newEmail": "..." }</c>
    /// sets another account's email address directly. The address is stored as confirmed, because the administrator vouches
    /// for it; no code is sent to it. Every session of the account is ended and its pending self-service email changes are
    /// cancelled. It returns 204 on success (also when the address is already the confirmed one), 400 for an invalid
    /// address, 404 for an unknown user and 409 when another account holds the address, and never returns a token or code.
    /// Like <c>MapAdminUserApi</c> the group requires the <c>Administrator</c> role, or the named
    /// <paramref name="authorizationPolicy"/>, so it is closed by default.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Choose the role or policy deliberately: anyone who passes it can move any account, including other administrators,
    /// to an address they control, and then use password recovery to take it over. Prefer a dedicated policy, for example
    /// one registered as <c>options.AddPolicy("EmailAdmin", policy =&gt; policy.RequireRole("SupportAdministrator"))</c>:
    /// </para>
    /// <code>
    /// app.MapGroup("api").MapUpdateUserEmailApi&lt;IdentityUser&lt;int&gt;&gt;("EmailAdmin");
    /// </code>
    /// <para>Register <see cref="IEmailChangeNotifier{TUser}"/> to tell the previous address about the change. Requires
    /// <c>AddVerificationServices</c> and <c>AddEmailChange</c>; mapping throws at startup when they are missing.</para>
    /// </remarks>
    public static IEndpointRouteBuilder MapUpdateUserEmailApi<TUser>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
        where TUser : class {
        ArgumentNullException.ThrowIfNull(endpoints);

        var availability = endpoints.ServiceProvider.GetService<IServiceProviderIsService>();
        if(availability == null ||
           !availability.IsService(typeof(IUserManager<TUser>)) ||
           !availability.IsService(typeof(IEmailChangeService<TUser>)))
            throw new InvalidOperationException("Admin email change endpoints require these registered services: IUserManager, IEmailChangeService. Call AddVerificationServices and AddEmailChange first.");

        var routeGroup = endpoints.MapGroup("admin/users").RequireTrustedOriginInCookieMode(endpoints);
        if(string.IsNullOrWhiteSpace(authorizationPolicy))
            routeGroup.RequireAuthorization(new AuthorizeAttribute { Roles = "Administrator" });
        else
            routeGroup.RequireAuthorization(authorizationPolicy);

        routeGroup.MapPut("{userId}/email", async Task<IResult> (
            [FromRoute] string userId,
            [FromBody] UpdateUserEmailModel request,
            IUserManager<TUser> userManager,
            IEmailChangeService<TUser> service,
            CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return TypedResults.NotFound();
                if(request == null)
                    return ValidationProblemFactory.CreateValidationProblem("InvalidEmail", "A new email address is required.");

                cancellationToken.ThrowIfCancellationRequested();
                var result = await service.SetEmailAsAdministratorAsync(user, request.NewEmail, cancellationToken);
                return result.Succeeded ? TypedResults.NoContent() : result.CreatePublicError();
            }).WithName("AdminUserEmail_Update").WithTags("Administrator APIs").WithSummary("Set the email address of a user (administrators only)")
              .Produces(StatusCodes.Status204NoContent)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden)
              .Produces(StatusCodes.Status404NotFound)
              .ProducesProblem(StatusCodes.Status409Conflict);
        return endpoints;
    }
}
