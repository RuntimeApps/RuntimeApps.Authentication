using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using RuntimeApps.Authentication.Endpoints.Common;
using RuntimeApps.Authentication.Endpoints.RateLimiting;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.Registration.Contracts;
using RuntimeApps.Authentication.Features.Registration.Models;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;
using RuntimeApps.Authentication.Shared.Models;
using static RuntimeApps.Authentication.Endpoints.Common.AuthenticationResponseFactory;

namespace RuntimeApps.Authentication.Endpoints.Registration {
    public static class RegistrationApiEndpointRouteBuilderExtensions {
        /// <summary>Maps the user-registration endpoint.</summary>
        public static IEndpointRouteBuilder MapRegistrationApi<TUser, TUserDto, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>, new()
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            endpoints.RequireServices("Registration",
                typeof(IRegistrationService<TUser, TKey>),
                typeof(IUserAccountService<TUser>),
                typeof(IUserMapper<TUser, TUserDto>),
                typeof(IVerificationWorkflowService<TUser, TKey>),
                typeof(IVerificationRequestStore<TKey>),
                typeof(IVerificationSender<TUser, TKey>));

            var routeGroup = endpoints.MapGroup("").AllowAnonymous();

            routeGroup.MapPost("register", async Task<IResult> (
                [FromBody] RegisterUserModel<TUserDto> user,
                IRegistrationService<TUser, TKey> registrationService,
                [FromServices] IUserMapper<TUser, TUserDto> mapper,
                HttpContext httpContext) => {
                    // Registration hashes a password, writes an account and sends an email, so count it per client address
                    // before doing any of that.
                    var limited = await httpContext.CheckRateLimitAsync(AuthenticationRateLimitPolicies.Register);
                    if(limited != null)
                        return limited;
                    if(user?.UserInfo == null)
                        return ValidationProblemFactory.CreateValidationProblem("InvalidRegistration", "User information is required.");

                    var result = await registrationService.RegisterAsync(
                        mapper.ToUser(user.UserInfo), user.Password, httpContext.RequestAborted);
                    if(!result.Succeeded)
                        return result.CreatePublicError();
                    return TypedResults.Accepted((string)null, result);
                }).WithName("Registration_Register").WithTags("Registration").WithSummary("Register a user")
                  .Produces<Result<RegistrationVerificationResponse>>(StatusCodes.Status202Accepted)
                  .ProducesValidationProblem(StatusCodes.Status400BadRequest)
                  .ProducesProblem(StatusCodes.Status429TooManyRequests)
                  .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.Register);

            return endpoints;
        }

        /// <summary>
        /// Maps registration verification and resend endpoints. Call <c>MapVerifyRegistrationApi</c> or
        /// <c>MapResendRegistrationApi</c> instead to expose one of them.
        /// </summary>
        public static IEndpointRouteBuilder MapVerificationApi<TUser, TUserDto, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>, new()
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            endpoints.RequireServices("Verification", typeof(IRegistrationService<TUser, TKey>), typeof(IUserMapper<TUser, TUserDto>), typeof(IVerificationWorkflowService<TUser, TKey>), typeof(IVerificationRequestStore<TKey>), typeof(IVerificationSender<TUser, TKey>));
            endpoints.MapVerifyRegistrationApi<TUser, TUserDto, TKey>();
            endpoints.MapResendRegistrationApi<TUser, TKey>();
            return endpoints;
        }

        /// <summary>Maps <c>POST register/verify</c>. Anonymous.</summary>
        public static IEndpointRouteBuilder MapVerifyRegistrationApi<TUser, TUserDto, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>, new()
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            endpoints.RequireServices("Verification",
                typeof(IRegistrationService<TUser, TKey>),
                typeof(IUserMapper<TUser, TUserDto>),
                typeof(IVerificationWorkflowService<TUser, TKey>),
                typeof(IVerificationRequestStore<TKey>),
                typeof(IVerificationSender<TUser, TKey>));
            var routeGroup = endpoints.MapGroup("").AllowAnonymous();

            routeGroup.MapPost("register/verify", async Task<IResult> (
                [FromBody] VerifyRegistrationModel request,
                IRegistrationService<TUser, TKey> registrationService,
                [FromServices] IUserMapper<TUser, TUserDto> mapper,
                HttpContext httpContext) => {
                    // The handle is the subject, so a developer can also limit guesses per verification request.
                    var limited = await httpContext.CheckRateLimitAsync(AuthenticationRateLimitPolicies.VerifyRegistration, request?.VerificationHandle);
                    if(limited != null)
                        return limited;
                    if(request == null)
                        return ValidationProblemFactory.CreateValidationProblem("InvalidVerification", "Verification handle and code are required.");

                    var result = await registrationService.VerifyAsync(
                        request.VerificationHandle, request.Code, httpContext.RequestAborted);
                    if(!result.Succeeded)
                        return result.CreatePublicError();
                    return TypedResults.Ok(MapResult<TUser, TUserDto, TKey>(result, mapper));
                }).WithName("Verification_VerifyRegistration").WithTags("Verification").WithSummary("Verify a registration")
                  .Produces<Result<TUserDto, Token>>(StatusCodes.Status200OK)
                  .ProducesProblem(StatusCodes.Status403Forbidden)
                  .ProducesValidationProblem(StatusCodes.Status400BadRequest)
                  .ProducesProblem(StatusCodes.Status429TooManyRequests)
                  .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.VerifyRegistration);

            return endpoints;
        }

        /// <summary>Maps <c>POST register/resend</c>, which sends a new registration code. Anonymous.</summary>
        public static IEndpointRouteBuilder MapResendRegistrationApi<TUser, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>, new()
            where TKey : IEquatable<TKey> {
            endpoints.RequireServices("Verification",
                typeof(IRegistrationService<TUser, TKey>),
                typeof(IVerificationWorkflowService<TUser, TKey>),
                typeof(IVerificationRequestStore<TKey>),
                typeof(IVerificationSender<TUser, TKey>));
            var routeGroup = endpoints.MapGroup("").AllowAnonymous();

            routeGroup.MapPost("register/resend", async Task<IResult> (
                [FromBody] ResendRegistrationVerificationModel request,
                IRegistrationService<TUser, TKey> registrationService,
                HttpContext httpContext) => {
                    var limited = await httpContext.CheckRateLimitAsync(AuthenticationRateLimitPolicies.ResendRegistration, request?.VerificationHandle);
                    if(limited != null)
                        return limited;
                    if(request == null)
                        return ValidationProblemFactory.CreateValidationProblem("InvalidVerification", "Verification handle is required.");

                    var result = await registrationService.ResendAsync(
                        request.VerificationHandle, httpContext.RequestAborted);
                    if(!result.Succeeded)
                        return result.CreatePublicError();
                    return TypedResults.Accepted((string)null, result);
                }).WithName("Verification_ResendRegistration").WithTags("Verification").WithSummary("Resend registration verification")
                  .Produces<Result<RegistrationVerificationResponse>>(StatusCodes.Status202Accepted)
                  .ProducesValidationProblem(StatusCodes.Status400BadRequest)
                  .ProducesProblem(StatusCodes.Status429TooManyRequests)
                  .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.ResendRegistration);

            return endpoints;
        }
    }
}
