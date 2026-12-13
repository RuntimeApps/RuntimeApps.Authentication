using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.Common;
using RuntimeApps.Authentication.Endpoints.ExternalLogin;
using RuntimeApps.Authentication.Endpoints.RateLimiting;
using RuntimeApps.Authentication.Endpoints.TwoFactor;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;
using RuntimeApps.Authentication.Shared.Models;
using static RuntimeApps.Authentication.Endpoints.Common.AuthenticationResponseFactory;

namespace RuntimeApps.Authentication.Endpoints.Authentication {
    public static class AuthenticationApiEndpointRouteBuilderExtensions {
        /// <summary>
        /// Maps login, and the external-login and two-factor login endpoints when those features are registered.
        /// Call <c>MapPasswordLoginApi</c>, <c>MapExternalLoginApi</c>, <c>MapTwoFactorLoginApi</c> or <c>MapTwoFactorSendApi</c> instead to expose only some of them.
        /// </summary>
        public static IEndpointRouteBuilder MapAuthenticationApi<TUser, TUserDto, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            endpoints.RequireServices("Authentication", typeof(IUserAccountService<TUser>), typeof(IUserMapper<TUser, TUserDto>));
            endpoints.MapPasswordLoginApi<TUser, TUserDto, TKey>();

            if(endpoints.ServiceProvider.GetService<IServiceProviderIsService>()
                ?.IsService(typeof(IExternalLoginProvider<TUser>)) == true) {
                endpoints.MapExternalLoginApi<TUser, TUserDto, TKey>();
            }

            // Mapped only when API two-factor login is registered (AddTwoFactor), like external login above.
            if(endpoints.ServiceProvider.GetService<IServiceProviderIsService>()
                ?.IsService(typeof(ITwoFactorLoginService<TUser>)) == true) {
                endpoints.MapTwoFactorLoginApi<TUser, TUserDto, TKey>();
                endpoints.MapTwoFactorSendApi<TUser>();
            }

            return endpoints;
        }

        /// <summary>Maps <c>POST login</c> (user name and password). Anonymous; cookie mode requires a trusted <c>Origin</c>.</summary>
        public static IEndpointRouteBuilder MapPasswordLoginApi<TUser, TUserDto, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            endpoints.RequireServices("Authentication", typeof(IUserAccountService<TUser>), typeof(IUserMapper<TUser, TUserDto>));
            // Login can be forged too (it would sign the victim in to an account the attacker chose), so it is covered.
            var routeGroup = endpoints.MapSignInGroup();

            routeGroup.MapPost("login", async Task<IResult> ([FromBody] UserLoginModel userLoginModel, IUserAccountService<TUser> userAccountService, [FromServices] IUserMapper<TUser, TUserDto> mapper, HttpContext context) => {
                // Count the attempt before any work. The account and the client address are both limited, so guessing one
                // account from one address and spreading guesses over many addresses are each throttled. The answer for a
                // throttled request does not depend on whether the account exists.
                var limited = await context.CheckRateLimitAsync(AuthenticationRateLimitPolicies.Login, userLoginModel?.UserName);
                if(limited != null)
                    return limited;
                if(string.IsNullOrWhiteSpace(userLoginModel?.UserName) || string.IsNullOrEmpty(userLoginModel.Password))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidLogin", "User name and password are required.");
                var result = await userAccountService.LoginAsync(userLoginModel.UserName, userLoginModel.Password, context.RequestAborted);
                if(!result.Succeeded) {
                    // Keep the existing two-factor continuation response separate from credential failures.
                    if(result.Code == ResultCode.Accepted)
                        return TypedResults.Accepted((string)null, CreateContinuation(result.Meta));
                    // Keep unknown, unconfirmed, locked, and incorrect-password failures indistinguishable.
                    return TypedResults.Problem(statusCode: StatusCodes.Status401Unauthorized,
                        title: "Authentication failed", detail: "The username or password is incorrect.",
                        extensions: new Dictionary<string, object> { ["code"] = "authentication_failed" });
                }
                return TypedResults.Ok(MapResult<TUser, TUserDto, TKey>(result, mapper));
            }).WithName("Authentication_Login").WithTags("Authentication").WithSummary("Log in")
              .Produces<Result<TUserDto, Token>>(StatusCodes.Status200OK)
              .Produces<AuthenticationContinuationResponse>(StatusCodes.Status202Accepted)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .ProducesProblem(StatusCodes.Status401Unauthorized)
              .ProducesProblem(StatusCodes.Status429TooManyRequests)
              .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.Login);

            return endpoints;
        }
    }
}
