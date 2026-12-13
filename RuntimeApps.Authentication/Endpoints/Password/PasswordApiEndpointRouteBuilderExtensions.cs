using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.Common;
using RuntimeApps.Authentication.Endpoints.RateLimiting;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using RuntimeApps.Authentication.Features.PasswordRecovery.Contracts;
using RuntimeApps.Authentication.Features.PasswordRecovery.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;
using System.Security.Claims;

namespace RuntimeApps.Authentication.Endpoints.Password {
    public static class PasswordApiEndpointRouteBuilderExtensions {
        /// <summary>
        /// Maps the optional password-recovery endpoints, <c>POST forgot-password</c> and <c>POST reset-password</c>. Call this explicitly to expose them,
        /// or call <c>MapForgotPasswordApi</c> or <c>MapResetPasswordApi</c> to expose one.
        /// </summary>
        public static IEndpointRouteBuilder MapPasswordRecoveryApi<TUser, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TKey : IEquatable<TKey> {
            endpoints.MapForgotPasswordApi<TUser, TKey>();
            endpoints.MapResetPasswordApi<TUser, TKey>();
            return endpoints;
        }

        /// <summary>Maps <c>POST forgot-password</c>. Anonymous; the answer does not reveal whether the account exists.</summary>
        public static IEndpointRouteBuilder MapForgotPasswordApi<TUser, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TKey : IEquatable<TKey> {
            RequireRecoveryServices<TUser, TKey>(endpoints);
            var routeGroup = endpoints.MapGroup("").AllowAnonymous();

            routeGroup.MapPost("forgot-password", async Task<IResult> (
                [FromBody] ForgotPasswordRequestModel request,
                IForgotPasswordService<TUser, TKey> service,
                HttpContext httpContext) => {
                    // Every request can send an email, so count it per client address (and per email if configured)
                    // before looking anything up. The answer is the same whether or not the account exists.
                    var limited = await httpContext.CheckRateLimitAsync(AuthenticationRateLimitPolicies.ForgotPassword, request?.Email);
                    if(limited != null)
                        return limited;
                    var result = await service.RequestAsync(request?.Email, httpContext.RequestAborted);
                    return TypedResults.Ok(result);
                }).WithName("PasswordRecovery_Forgot").WithTags("Password recovery").WithSummary("Request a password reset")
                  .Produces<ForgotPasswordResponse>(StatusCodes.Status200OK)
                  .ProducesProblem(StatusCodes.Status429TooManyRequests)
                  .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.ForgotPassword);

            return endpoints;
        }

        /// <summary>Maps <c>POST reset-password</c>. Anonymous.</summary>
        public static IEndpointRouteBuilder MapResetPasswordApi<TUser, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TKey : IEquatable<TKey> {
            RequireRecoveryServices<TUser, TKey>(endpoints);
            var routeGroup = endpoints.MapGroup("").AllowAnonymous();

            routeGroup.MapPost("reset-password", async Task<IResult> (
                [FromBody] ResetPasswordModel request,
                IForgotPasswordService<TUser, TKey> service,
                HttpContext httpContext) => {
                    // The handle is the subject, so guessing the code can also be limited per reset request.
                    var limited = await httpContext.CheckRateLimitAsync(AuthenticationRateLimitPolicies.ResetPassword, request?.VerificationHandle);
                    if(limited != null)
                        return limited;
                    if(request == null) {
                        return ValidationProblemFactory.CreateValidationProblem(
                            "InvalidPasswordReset", "The password reset request is invalid.");
                    }

                    var result = await service.ResetAsync(
                        request.VerificationHandle, request.Credential, request.NewPassword,
                        httpContext.RequestAborted);
                    if(!result.Succeeded)
                        return result.CreatePublicError();
                    return TypedResults.Ok();
                }).WithName("PasswordRecovery_Reset").WithTags("Password recovery").WithSummary("Reset a password")
                  .Produces(StatusCodes.Status200OK)
                  .ProducesValidationProblem(StatusCodes.Status400BadRequest)
                  .ProducesProblem(StatusCodes.Status429TooManyRequests)
                  .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.ResetPassword);

            return endpoints;
        }

        /// <summary>Maps <c>POST password/change</c> for the signed-in account (change the password with the current one).</summary>
        public static IEndpointRouteBuilder MapChangePasswordApi<TUser, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TKey : IEquatable<TKey> {
            endpoints.RequireServices("Password", typeof(IUserManager<TUser>), typeof(IUserPasswordManager<TUser>));
            var routeGroup = endpoints.MapSignedInGroup();

            routeGroup.MapPost("password/change", async Task<IResult> ([FromBody] ChangePasswordModel input, IUserManager<TUser> userManager, IUserPasswordManager<TUser> passwordManager, HttpContext httpContext, CancellationToken cancellationToken, [FromServices] ISessionRevocationService<TUser> sessionRevocation = null, [FromServices] IAuthenticationEventPublisher events = null) => {
                // A wrong current password does not count toward Identity lockout, so a stolen session could guess it
                // without limit. Count attempts per account (taken from the token, no lookup) and client address.
                var limited = await httpContext.CheckRateLimitAsync(AuthenticationRateLimitPolicies.ChangePassword, httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier));
                if(limited != null)
                    return limited;
                if(string.IsNullOrEmpty(input?.CurrentPassword) || string.IsNullOrEmpty(input.NewPassword))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidPassword", "Current and new passwords are required.");
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.GetUserAsync(httpContext.User);
                if(user == null)
                    return TypedResults.Unauthorized();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await passwordManager.ChangePasswordAsync(user, input.CurrentPassword, input.NewPassword);
                if(!result.Succeeded)
                    return result.CreatePublicError();

                await events.PublishForAsync(new PasswordChanged(), (object)user.Id);
                if(sessionRevocation != null)
                    await sessionRevocation.RevokeAllSessionsAsync(user, SessionRevocationReasons.PasswordChanged, CancellationToken.None);

                return TypedResults.Ok();
            }).WithName("AccountManagement_ChangePassword").WithTags("Account management").WithSummary("Change the current password")
              .Produces(StatusCodes.Status200OK)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden)
              .ProducesProblem(StatusCodes.Status429TooManyRequests)
              .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.ChangePassword);

            return endpoints;
        }

        /// <summary>
        /// Maps <c>POST password</c>, which adds a password to the signed-in account that has none. It needs no re-authentication, only a
        /// signed-in session.
        /// </summary>
        public static IEndpointRouteBuilder MapAddPasswordApi<TUser, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TKey : IEquatable<TKey> {
            endpoints.RequireServices("Password", typeof(IUserManager<TUser>), typeof(IUserPasswordManager<TUser>));
            var routeGroup = endpoints.MapSignedInGroup();

            routeGroup.MapPost("password", async Task<IResult> ([FromBody] AddPasswordRequest request, IUserManager<TUser> userManager, IUserPasswordManager<TUser> passwordManager, HttpContext httpContext, CancellationToken cancellationToken, [FromServices] ISessionRevocationService<TUser> sessionRevocation = null, [FromServices] IAuthenticationEventPublisher events = null) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.GetUserAsync(httpContext.User);
                if(user == null)
                    return TypedResults.Unauthorized();
                if(string.IsNullOrEmpty(request?.Password))
                    return ValidationProblemFactory.CreateValidationProblem("InvalidPassword", "Password is required.");

                cancellationToken.ThrowIfCancellationRequested();
                var result = await passwordManager.AddPasswordAsync(user, request?.Password);
                if(!result.Succeeded)
                    return result.CreatePublicError();

                await events.PublishForAsync(new PasswordAdded(), (object)user.Id);
                if(sessionRevocation != null)
                    await sessionRevocation.RevokeAllSessionsAsync(user, SessionRevocationReasons.PasswordAdded, CancellationToken.None);

                return TypedResults.Ok();
            }).WithName("AccountManagement_AddPassword").WithTags("Account management").WithSummary("Add a password to the current account")
              .Produces(StatusCodes.Status200OK)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden);

            return endpoints;
        }

        private static void RequireRecoveryServices<TUser, TKey>(IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TKey : IEquatable<TKey> {
            ArgumentNullException.ThrowIfNull(endpoints);

            var availability = endpoints.ServiceProvider.GetService<IServiceProviderIsService>();
            if(availability == null)
                throw new InvalidOperationException("Password recovery endpoints require IServiceProviderIsService to validate their dependencies.");
            var requiredServices = new[] {
                typeof(IForgotPasswordService<TUser, TKey>),
                typeof(IForgotPasswordVerificationWorkflow<TUser, TKey>),
                typeof(IVerificationRequestStore<TKey>),
                typeof(IVerificationSender<TUser, TKey>),
                typeof(IUserManager<TUser>),
                typeof(UserManager<TUser>)
            };
            var missing = requiredServices.Where(type => !availability.IsService(type)).ToArray();
            if(missing.Length > 0) {
                throw new InvalidOperationException(
                    "Forgot-password endpoints require AddVerificationServices(), AddForgotPassword(), " +
                    "a persistent verification request store, and a verification sender. Missing: " +
                    string.Join(", ", missing.Select(type => type.Name)));
            }
        }
    }
}
