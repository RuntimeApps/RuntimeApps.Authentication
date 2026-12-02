using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.RateLimiting;
using RuntimeApps.Authentication.Features.PasswordRecovery.Contracts;
using RuntimeApps.Authentication.Features.PasswordRecovery.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;
namespace RuntimeApps.Authentication.Endpoints.PasswordRecovery {
    public static class ForgotPasswordApiEndpointRouteBuilderExtensions {
        /// <summary>
        /// Maps the optional password-recovery endpoints. Call this explicitly to expose them.
        /// </summary>
        public static IEndpointRouteBuilder MapPasswordRecoveryApi<TUser, TKey>(
            this IEndpointRouteBuilder endpoints)
            where TUser : Microsoft.AspNetCore.Identity.IdentityUser<TKey>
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
                typeof(Microsoft.AspNetCore.Identity.UserManager<TUser>)
            };
            var missing = requiredServices.Where(type => !availability.IsService(type)).ToArray();
            if(missing.Length > 0)
                throw new InvalidOperationException(
                    "Forgot-password endpoints require AddVerificationServices(), AddForgotPassword(), " +
                    "a persistent verification request store, and a verification sender. Missing: " +
                    string.Join(", ", missing.Select(type => type.Name)));

            var group = endpoints.MapGroup("").AllowAnonymous();
            group.MapPost("forgot-password", async Task<IResult> (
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

            group.MapPost("reset-password", async Task<IResult> (
                [FromBody] ResetPasswordModel request,
                IForgotPasswordService<TUser, TKey> service,
                HttpContext httpContext) => {
                    // The handle is the subject, so guessing the code can also be limited per reset request.
                    var limited = await httpContext.CheckRateLimitAsync(AuthenticationRateLimitPolicies.ResetPassword, request?.VerificationHandle);
                    if(limited != null)
                        return limited;
                    if(request == null)
                        return ValidationProblemFactory.CreateValidationProblem(
                            "InvalidPasswordReset", "The password reset request is invalid.");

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
    }
}
