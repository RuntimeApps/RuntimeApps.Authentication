using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using RuntimeApps.Authentication.Endpoints.Common;
using RuntimeApps.Authentication.Endpoints.RateLimiting;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.ExternalLogin.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;
using RuntimeApps.Authentication.Shared.Models;
using System.Security.Claims;
using static RuntimeApps.Authentication.Endpoints.Common.AuthenticationResponseFactory;

namespace RuntimeApps.Authentication.Endpoints.ExternalLogin {
    public static class ExternalLoginApiEndpointRouteBuilderExtensions {
        /// <summary>Maps <c>POST login/external</c>. Anonymous; cookie mode requires a trusted <c>Origin</c>. Requires an external login provider.</summary>
        public static IEndpointRouteBuilder MapExternalLoginApi<TUser, TUserDto, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            endpoints.RequireServices("External login", typeof(IUserAccountService<TUser>), typeof(IUserMapper<TUser, TUserDto>), typeof(IExternalLoginProvider<TUser>));
            var routeGroup = endpoints.MapSignInGroup();

            routeGroup.MapPost("login/external", async Task<IResult> ([FromBody] ExternalAuthModel request, IUserAccountService<TUser> userAccountService, [FromServices] IUserMapper<TUser, TUserDto> mapper, HttpContext context) => {
                // The provider token is validated remotely, so count it per client address before doing that.
                var limited = await context.CheckRateLimitAsync(AuthenticationRateLimitPolicies.ExternalLogin);
                if(limited != null)
                    return limited;
                if(string.IsNullOrWhiteSpace(request?.Provider) || string.IsNullOrWhiteSpace(request.Token))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidExternalLogin", "Provider and token are required.");
                var result = await userAccountService.ExternalLoginAsync(request.Provider, request.Token, context.RequestAborted);
                if(!result.Succeeded) {
                    // The provider login passed but the user must still answer the local second factor.
                    if(result.Code == ResultCode.Accepted)
                        return TypedResults.Accepted((string)null, CreateContinuation(result.Meta));
                    return PublicErrorFactory.CreateExternalAuthenticationFailure();
                }
                return TypedResults.Ok(MapResult<TUser, TUserDto, TKey>(result, mapper));
            }).WithName("Authentication_ExternalLogin").WithTags("Authentication").WithSummary("Log in with an external provider")
              .Produces<Result<TUserDto, Token>>(StatusCodes.Status200OK)
              .Produces<AuthenticationContinuationResponse>(StatusCodes.Status202Accepted)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .ProducesProblem(StatusCodes.Status401Unauthorized)
              .ProducesProblem(StatusCodes.Status429TooManyRequests)
              .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.ExternalLogin);

            return endpoints;
        }

        /// <summary>Maps <c>GET logins</c>, the external logins linked to the signed-in account.</summary>
        public static IEndpointRouteBuilder MapListExternalLoginsApi<TUser>(this IEndpointRouteBuilder endpoints)
            where TUser : class {
            endpoints.RequireServices("External login", typeof(IUserManager<TUser>), typeof(IExternalLoginService<TUser>));
            var routeGroup = endpoints.MapSignedInGroup();

            routeGroup.MapGet("logins", async Task<IResult> (IUserManager<TUser> userManager, IExternalLoginService<TUser> externalLoginService, HttpContext httpContext, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.GetUserAsync(httpContext.User);
                if(user == null)
                    return TypedResults.Unauthorized();

                cancellationToken.ThrowIfCancellationRequested();
                return TypedResults.Ok(await externalLoginService.ListLoginsAsync(user, cancellationToken));
            }).WithName("AccountManagement_ListExternalLogins").WithTags("Account management").WithSummary("List the external logins linked to the current account")
              .Produces<IReadOnlyList<ExternalLoginSummary>>(StatusCodes.Status200OK)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden);

            return endpoints;
        }

        /// <summary>Maps <c>POST logins/link</c>, which links an external login to the signed-in account after re-authentication.</summary>
        public static IEndpointRouteBuilder MapLinkExternalLoginApi<TUser>(this IEndpointRouteBuilder endpoints)
            where TUser : class {
            endpoints.RequireServices("External login", typeof(IUserManager<TUser>), typeof(IExternalLoginService<TUser>));
            var routeGroup = endpoints.MapSignedInGroup();

            routeGroup.MapPost("logins/link", async Task<IResult> ([FromBody] LinkExternalLoginModel request, IUserManager<TUser> userManager, IExternalLoginService<TUser> externalLoginService, HttpContext httpContext, CancellationToken cancellationToken) => {
                var limited = await httpContext.CheckRateLimitAsync(AuthenticationRateLimitPolicies.LinkExternalLogin, httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier));
                if(limited != null)
                    return limited;
                if(string.IsNullOrWhiteSpace(request?.Provider) || string.IsNullOrWhiteSpace(request.Token))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidExternalLogin", "Provider and token are required.");
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.GetUserAsync(httpContext.User);
                if(user == null)
                    return TypedResults.Unauthorized();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await externalLoginService.LinkAsync(user, request, cancellationToken);
                return result.Succeeded ? TypedResults.Ok() : result.CreatePublicError();
            }).WithName("AccountManagement_LinkExternalLogin").WithTags("Account management").WithSummary("Link an external login to the current account after re-authentication")
              .Produces(StatusCodes.Status200OK)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden)
              .Produces(StatusCodes.Status409Conflict)
              .ProducesProblem(StatusCodes.Status429TooManyRequests)
              .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.LinkExternalLogin);

            return endpoints;
        }

        /// <summary>Maps <c>POST logins/unlink</c>, which unlinks an external login unless it is the last way to sign in.</summary>
        public static IEndpointRouteBuilder MapUnlinkExternalLoginApi<TUser>(this IEndpointRouteBuilder endpoints)
            where TUser : class {
            endpoints.RequireServices("External login", typeof(IUserManager<TUser>), typeof(IExternalLoginService<TUser>));
            var routeGroup = endpoints.MapSignedInGroup();

            routeGroup.MapPost("logins/unlink", async Task<IResult> ([FromBody] UnlinkExternalLoginModel request, IUserManager<TUser> userManager, IExternalLoginService<TUser> externalLoginService, HttpContext httpContext, CancellationToken cancellationToken) => {
                if(string.IsNullOrWhiteSpace(request?.Provider))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidExternalLogin", "Provider is required.");
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.GetUserAsync(httpContext.User);
                if(user == null)
                    return TypedResults.Unauthorized();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await externalLoginService.UnlinkAsync(user, request.Provider, cancellationToken);
                return result.Succeeded ? TypedResults.Ok() : result.CreatePublicError();
            }).WithName("AccountManagement_UnlinkExternalLogin").WithTags("Account management").WithSummary("Unlink an external login unless it is the last authentication method")
              .Produces(StatusCodes.Status200OK)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden)
              .Produces(StatusCodes.Status409Conflict);

            return endpoints;
        }
    }
}
