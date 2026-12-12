using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Endpoints.Common;
using RuntimeApps.Authentication.Endpoints.RateLimiting;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;
using RuntimeApps.Authentication.Shared.Models;
using System.Security.Claims;
using static RuntimeApps.Authentication.Endpoints.Common.AuthenticationResponseFactory;

namespace RuntimeApps.Authentication.Endpoints.TwoFactor {
    public static class TwoFactorApiEndpointRouteBuilderExtensions {
        /// <summary>Maps <c>POST login/two-factor</c>, which completes a pending login. Anonymous; requires <c>AddTwoFactor</c>.</summary>
        public static IEndpointRouteBuilder MapTwoFactorLoginApi<TUser, TUserDto, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            endpoints.RequireServices("Two-factor", typeof(ITwoFactorLoginService<TUser>), typeof(IUserMapper<TUser, TUserDto>));
            var routeGroup = endpoints.MapSignInGroup();

            routeGroup.MapPost("login/two-factor", async Task<IResult> ([FromBody] TwoFactorLoginModel request, ITwoFactorLoginService<TUser> twoFactorLogin, [FromServices] IUserMapper<TUser, TUserDto> mapper, HttpContext context) => {
                // Throttle before doing any work, so guessing is limited per client address and per challenge.
                var limited = await context.CheckRateLimitAsync(AuthenticationRateLimitPolicies.TwoFactorLogin, request?.Challenge);
                if(limited != null)
                    return limited;
                if(string.IsNullOrWhiteSpace(request?.Challenge) || string.IsNullOrWhiteSpace(request.Method) || string.IsNullOrWhiteSpace(request.Code))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidTwoFactorLogin", "Challenge, method and code are required.");
                var result = await twoFactorLogin.CompleteAsync(request.Challenge, request.Method, request.Code, context.RequestAborted);
                // Wrong code, expired or used challenge, unknown method and ineligible account all look the same.
                if(!result.Succeeded)
                    return PublicErrorFactory.CreateTwoFactorLoginFailure();
                return TypedResults.Ok(MapResult<TUser, TUserDto, TKey>(result, mapper));
            }).WithName("Authentication_LoginTwoFactor").WithTags("Authentication").WithSummary("Complete a login with a second factor")
              .Produces<Result<TUserDto, Token>>(StatusCodes.Status200OK)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .ProducesProblem(StatusCodes.Status401Unauthorized)
              .ProducesProblem(StatusCodes.Status429TooManyRequests)
              .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.TwoFactorLogin);

            return endpoints;
        }

        /// <summary>Maps <c>POST login/two-factor/send</c>, which delivers a code for a pending login. Anonymous; requires <c>AddTwoFactor</c>.</summary>
        public static IEndpointRouteBuilder MapTwoFactorSendApi<TUser>(this IEndpointRouteBuilder endpoints)
            where TUser : class {
            endpoints.RequireServices("Two-factor", typeof(ITwoFactorLoginService<TUser>));
            var routeGroup = endpoints.MapSignInGroup();

            routeGroup.MapPost("login/two-factor/send", async Task<IResult> ([FromBody] TwoFactorSendModel request, ITwoFactorLoginService<TUser> twoFactorLogin, IOptions<TwoFactorOptions> twoFactorOptions, HttpContext context) => {
                // Every send can deliver an email or SMS, so throttle before any work.
                var limited = await context.CheckRateLimitAsync(AuthenticationRateLimitPolicies.TwoFactorSend, request?.Challenge);
                if(limited != null)
                    return limited;
                if(string.IsNullOrWhiteSpace(request?.Challenge) || string.IsNullOrWhiteSpace(request.Method))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidTwoFactorLogin", "Challenge and method are required.");
                var outcome = await twoFactorLogin.SendCodeAsync(request.Challenge, request.Method, context.RequestAborted);
                switch(outcome) {
                    case TwoFactorSendOutcome.Sent:
                        return TypedResults.NoContent();
                    case TwoFactorSendOutcome.Throttled:
                        context.Response.Headers.RetryAfter = ((int)Math.Ceiling(twoFactorOptions.Value.SendCooldown.TotalSeconds)).ToString(System.Globalization.CultureInfo.InvariantCulture);
                        return Results.StatusCode(StatusCodes.Status429TooManyRequests);
                    default:
                        // Unknown or used challenge, ineligible account, unknown or unenrolled method: all look the same.
                        return PublicErrorFactory.CreateTwoFactorLoginFailure();
                }
            }).WithName("Authentication_SendTwoFactorCode").WithTags("Authentication").WithSummary("Deliver a second-factor code (email, SMS) for a pending login")
              .Produces(StatusCodes.Status204NoContent)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .ProducesProblem(StatusCodes.Status401Unauthorized)
              .ProducesProblem(StatusCodes.Status429TooManyRequests)
              .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.TwoFactorSend);

            return endpoints;
        }

        /// <summary>Maps <c>GET two-factor</c>, the two-factor status of the signed-in account.</summary>
        public static IEndpointRouteBuilder MapGetTwoFactorApi<TUser>(this IEndpointRouteBuilder endpoints)
            where TUser : class {
            endpoints.RequireServices("Two-factor", typeof(IUserManager<TUser>), typeof(ITwoFactorManagementService<TUser>));
            var routeGroup = endpoints.MapSignedInGroup();

            routeGroup.MapGet("two-factor", async Task<IResult> (IUserManager<TUser> userManager, ITwoFactorManagementService<TUser> twoFactor, HttpContext httpContext, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.GetUserAsync(httpContext.User);
                if(user == null)
                    return TypedResults.Unauthorized();

                cancellationToken.ThrowIfCancellationRequested();
                return TypedResults.Ok(await twoFactor.GetStatusAsync(user, cancellationToken));
            }).WithName("AccountManagement_GetTwoFactor").WithTags("Account management").WithSummary("Get the two-factor status of the current account")
              .Produces<TwoFactorStatus>(StatusCodes.Status200OK)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden);

            return endpoints;
        }

        /// <summary>Maps <c>POST two-factor/methods/{method}/setup</c> for the signed-in account.</summary>
        public static IEndpointRouteBuilder MapTwoFactorSetupApi<TUser>(this IEndpointRouteBuilder endpoints)
            where TUser : class {
            endpoints.RequireServices("Two-factor", typeof(IUserManager<TUser>), typeof(ITwoFactorManagementService<TUser>));
            var routeGroup = endpoints.MapSignedInGroup();

            routeGroup.MapPost("two-factor/methods/{method}/setup", async Task<IResult> (string method, [FromBody] TwoFactorSetupModel request, IUserManager<TUser> userManager, ITwoFactorManagementService<TUser> twoFactor, HttpContext httpContext, CancellationToken cancellationToken) => {
                var limited = await httpContext.CheckRateLimitAsync(AuthenticationRateLimitPolicies.TwoFactorManagement, httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier));
                if(limited != null)
                    return limited;
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.GetUserAsync(httpContext.User);
                if(user == null)
                    return TypedResults.Unauthorized();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await twoFactor.BeginSetupAsync(user, method, request, cancellationToken);
                if(!result.Succeeded)
                    return result.CreatePublicError();
                // The response carries the shared secret, so it must never be stored by a cache or proxy.
                httpContext.Response.Headers.CacheControl = "no-store";
                httpContext.Response.Headers.Pragma = "no-cache";
                return TypedResults.Ok(result.Data);
            }).WithName("AccountManagement_SetUpTwoFactor").WithTags("Account management").WithSummary("Start two-factor setup for a method after re-authentication")
              .Produces<TwoFactorEnrollmentInfo>(StatusCodes.Status200OK)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden)
              .Produces(StatusCodes.Status409Conflict)
              .Produces(StatusCodes.Status423Locked)
              .ProducesProblem(StatusCodes.Status429TooManyRequests)
              .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.TwoFactorManagement);

            return endpoints;
        }

        /// <summary>Maps <c>POST two-factor/methods/{method}/confirm</c> for the signed-in account.</summary>
        public static IEndpointRouteBuilder MapTwoFactorConfirmApi<TUser>(this IEndpointRouteBuilder endpoints)
            where TUser : class {
            endpoints.RequireServices("Two-factor", typeof(IUserManager<TUser>), typeof(ITwoFactorManagementService<TUser>));
            var routeGroup = endpoints.MapSignedInGroup();

            routeGroup.MapPost("two-factor/methods/{method}/confirm", async Task<IResult> (string method, [FromBody] TwoFactorConfirmModel request, IUserManager<TUser> userManager, ITwoFactorManagementService<TUser> twoFactor, HttpContext httpContext, CancellationToken cancellationToken) => {
                // Guessing a code is the attack here, so throttle before any work.
                var limited = await httpContext.CheckRateLimitAsync(AuthenticationRateLimitPolicies.TwoFactorManagement, httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier));
                if(limited != null)
                    return limited;
                if(string.IsNullOrWhiteSpace(request?.Code))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidTwoFactorCode", "A code is required.");
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.GetUserAsync(httpContext.User);
                if(user == null)
                    return TypedResults.Unauthorized();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await twoFactor.ConfirmSetupAsync(user, method, request.Code, cancellationToken);
                return result.Succeeded ? TypedResults.Ok(result.Data) : result.CreatePublicError();
            }).WithName("AccountManagement_ConfirmTwoFactor").WithTags("Account management").WithSummary("Confirm a started two-factor setup with a code and turn two-factor on")
              .Produces<TwoFactorStatus>(StatusCodes.Status200OK)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden)
              .Produces(StatusCodes.Status409Conflict)
              .Produces(StatusCodes.Status423Locked)
              .ProducesProblem(StatusCodes.Status429TooManyRequests)
              .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.TwoFactorManagement);

            return endpoints;
        }

        /// <summary>Maps <c>POST two-factor/disable</c> for the signed-in account.</summary>
        public static IEndpointRouteBuilder MapTwoFactorDisableApi<TUser>(this IEndpointRouteBuilder endpoints)
            where TUser : class {
            endpoints.RequireServices("Two-factor", typeof(IUserManager<TUser>), typeof(ITwoFactorManagementService<TUser>));
            var routeGroup = endpoints.MapSignedInGroup();

            routeGroup.MapPost("two-factor/disable", async Task<IResult> ([FromBody] TwoFactorDisableModel request, IUserManager<TUser> userManager, ITwoFactorManagementService<TUser> twoFactor, HttpContext httpContext, CancellationToken cancellationToken) => {
                var limited = await httpContext.CheckRateLimitAsync(AuthenticationRateLimitPolicies.TwoFactorManagement, httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier));
                if(limited != null)
                    return limited;
                if(string.IsNullOrWhiteSpace(request?.Method) || string.IsNullOrWhiteSpace(request.Code))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidTwoFactorRequest", "A method and a code are required.");
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.GetUserAsync(httpContext.User);
                if(user == null)
                    return TypedResults.Unauthorized();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await twoFactor.DisableAsync(user, request, cancellationToken);
                return result.Succeeded ? TypedResults.Ok(result.Data) : result.CreatePublicError();
            }).WithName("AccountManagement_DisableTwoFactor").WithTags("Account management").WithSummary("Turn two-factor off after re-authentication and a current code")
              .Produces<TwoFactorStatus>(StatusCodes.Status200OK)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden)
              .Produces(StatusCodes.Status409Conflict)
              .Produces(StatusCodes.Status423Locked)
              .ProducesProblem(StatusCodes.Status429TooManyRequests)
              .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.TwoFactorManagement);

            return endpoints;
        }
    }
}
