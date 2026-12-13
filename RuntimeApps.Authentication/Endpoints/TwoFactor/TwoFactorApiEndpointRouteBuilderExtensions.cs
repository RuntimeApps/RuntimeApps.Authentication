using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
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
               !availability.IsService(typeof(ITwoFactorManagementService<TUser>))) {
                throw new InvalidOperationException("Admin two-factor endpoints require these registered services: IUserManager, ITwoFactorManagementService. Call AddTwoFactor first.");
            }

            var routeGroup = endpoints.MapAdminUsersGroup(authorizationPolicy);

            routeGroup.MapDelete("{userId}/two-factor", async Task<IResult> ([FromRoute] string userId, IUserManager<TUser> userManager, ITwoFactorManagementService<TUser> twoFactorAdmin, CancellationToken cancellationToken) => {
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

            return endpoints;
        }
    }
}
