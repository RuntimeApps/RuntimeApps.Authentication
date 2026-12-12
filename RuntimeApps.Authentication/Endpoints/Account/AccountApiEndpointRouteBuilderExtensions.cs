using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.Common;
using RuntimeApps.Authentication.Endpoints.ExternalLogin;
using RuntimeApps.Authentication.Endpoints.Password;
using RuntimeApps.Authentication.Endpoints.RateLimiting;
using RuntimeApps.Authentication.Endpoints.Security;
using RuntimeApps.Authentication.Endpoints.TwoFactor;
using RuntimeApps.Authentication.Endpoints.Users;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.Registration.Contracts;
using RuntimeApps.Authentication.Features.Registration.Models;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;
using RuntimeApps.Authentication.Shared.Models;
using static RuntimeApps.Authentication.Endpoints.Common.AuthenticationResponseFactory;
namespace RuntimeApps.Authentication.Endpoints.Account {
    public static class AccountApiEndpointRouteBuilderExtensions {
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

        /// <summary>Maps registration verification and resend endpoints.</summary>
        public static IEndpointRouteBuilder MapVerificationApi<TUser, TUserDto, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>, new()
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            endpoints.RequireServices("Verification", typeof(IRegistrationService<TUser, TKey>), typeof(IUserMapper<TUser, TUserDto>), typeof(IVerificationWorkflowService<TUser, TKey>), typeof(IVerificationRequestStore<TKey>), typeof(IVerificationSender<TUser, TKey>));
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

        /// <summary>
        /// Maps administrator-only user endpoints: creating users that are already email-confirmed (no authentication
        /// token is issued), and, when <c>AddTwoFactor</c> is registered, <c>DELETE admin/users/{userId}/two-factor</c>,
        /// which removes the second factor from a user's account (see <c>MapAdminTwoFactorApi</c>), and
        /// <c>DELETE admin/users/{userId}/sessions</c>, which ends every session of a user: refresh tokens are revoked and the
        /// security stamp is rotated so issued access tokens and cookie sessions stop working too (204, or 404 for an unknown
        /// user, and no token is returned). Everything in the
        /// group requires the <c>Administrator</c> role, or the named <paramref name="authorizationPolicy"/>.
        /// </summary>
        /// <param name="mapTwoFactorReset">
        /// Set to false to leave the two-factor reset out, for example to expose it under a different route group with
        /// <c>MapAdminTwoFactorApi</c>. It is not mapped when two-factor is not registered.
        /// </param>
        /// <param name="mapSessionRevocation">Set to false to leave out <c>DELETE admin/users/{userId}/sessions</c>.</param>
        public static IEndpointRouteBuilder MapAdminUserApi<TUser, TUserDto, TKey>(
            this IEndpointRouteBuilder endpoints,
            string authorizationPolicy = null,
            bool mapTwoFactorReset = true,
            bool mapSessionRevocation = true)
            where TUser : IdentityUser<TKey>
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            var serviceAvailability = endpoints.ServiceProvider.GetRequiredService<IServiceProviderIsService>();
            if(!serviceAvailability.IsService(typeof(IUserManager<TUser>)) ||
               !serviceAvailability.IsService(typeof(IUserMapper<TUser, TUserDto>)))
                throw new InvalidOperationException("Admin user endpoints require IUserManager and the configured user mapper.");

            var routeGroup = endpoints.MapGroup("admin/users").RequireTrustedOriginInCookieMode(endpoints);
            if(string.IsNullOrWhiteSpace(authorizationPolicy))
                routeGroup.RequireAuthorization(new AuthorizeAttribute { Roles = "Administrator" });
            else
                routeGroup.RequireAuthorization(authorizationPolicy);

            routeGroup.MapPost("", async Task<IResult> (
                [FromBody] RegisterUserModel<TUserDto> request,
                IUserManager<TUser> userManager,
                [FromServices] IUserMapper<TUser, TUserDto> mapper,
                CancellationToken cancellationToken) => {
                    if(request?.UserInfo == null || string.IsNullOrEmpty(request.Password))
                        return ValidationProblemFactory.CreateValidationProblem(
                            "InvalidUser", "User information and password are required.");

                    cancellationToken.ThrowIfCancellationRequested();
                    var user = mapper.ToUser(request.UserInfo);
                    if(string.IsNullOrWhiteSpace(user.UserName))
                        user.UserName = user.Email;
                    user.EmailConfirmed = true;

                    var result = await userManager.CreateAsync(user, request.Password);
                    if(!result.Succeeded)
                        return result.CreatePublicError();

                    return TypedResults.Ok(mapper.ToDto(user));
                }).Produces<TUserDto>(StatusCodes.Status200OK)
                  .ProducesValidationProblem(StatusCodes.Status400BadRequest)
                  .Produces(StatusCodes.Status401Unauthorized)
                  .Produces(StatusCodes.Status403Forbidden);

            if(mapTwoFactorReset && serviceAvailability.IsService(typeof(ITwoFactorManagementService<TUser>)))
                AdminTwoFactorApiEndpointRouteBuilderExtensions.MapTwoFactorReset<TUser>(routeGroup);

            if(mapSessionRevocation && serviceAvailability.IsService(typeof(ISessionRevocationService<TUser>)))
                AdminSessionApiEndpointRouteBuilderExtensions.MapSessionRevocation<TUser>(routeGroup);

            return endpoints;
        }

        /// <summary>Maps authenticated current-account and password-management endpoints.</summary>
        /// <param name="mapChangePassword">Set to false to leave out <c>POST password/change</c> (change the password with the current one).</param>
        /// <param name="mapAddPassword">
        /// Set to false to leave out <c>POST password</c> (add a password to an account that has none). Leave it out when accounts
        /// must only sign in through an external provider, or when you want your own rule in front of it: it needs no
        /// re-authentication, only a signed-in session.
        /// </param>
        /// <remarks>Each endpoint also has its own <c>Map...Api</c> method, to expose only some of them.</remarks>
        public static IEndpointRouteBuilder MapAccountManagementApi<TUser, TUserDto, TKey>(
            this IEndpointRouteBuilder endpoints,
            bool mapChangePassword = true,
            bool mapAddPassword = true)
            where TUser : IdentityUser<TKey>
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            var required = new List<Type> { typeof(IUserManager<TUser>), typeof(IUserMapper<TUser, TUserDto>) };
            if(mapChangePassword || mapAddPassword)
                required.Add(typeof(IUserPasswordManager<TUser>));
            endpoints.RequireServices("Account management", required.ToArray());

            endpoints.MapGetAccountApi<TUser, TUserDto>();
            if(mapChangePassword)
                endpoints.MapChangePasswordApi<TUser, TKey>();
            if(mapAddPassword)
                endpoints.MapAddPasswordApi<TUser, TKey>();

            // Linking is only offered when at least one external login provider is registered.
            if(endpoints.ServiceProvider.GetService<IServiceProviderIsService>()
                ?.IsService(typeof(IExternalLoginService<TUser>)) == true) {
                endpoints.MapListExternalLoginsApi<TUser>();
                endpoints.MapLinkExternalLoginApi<TUser>();
                endpoints.MapUnlinkExternalLoginApi<TUser>();
            }

            // Two-factor management is offered only when AddTwoFactor is registered.
            if(endpoints.ServiceProvider.GetService<IServiceProviderIsService>()
                ?.IsService(typeof(ITwoFactorManagementService<TUser>)) == true) {
                endpoints.MapGetTwoFactorApi<TUser>();
                endpoints.MapTwoFactorSetupApi<TUser>();
                endpoints.MapTwoFactorConfirmApi<TUser>();
                endpoints.MapTwoFactorDisableApi<TUser>();
            }

            return endpoints;
        }

        /// <summary>Maps <c>GET</c> on the group root, which returns the signed-in account.</summary>
        public static IEndpointRouteBuilder MapGetAccountApi<TUser, TUserDto>(this IEndpointRouteBuilder endpoints)
            where TUser : class
            where TUserDto : class {
            endpoints.RequireServices("Account management", typeof(IUserManager<TUser>), typeof(IUserMapper<TUser, TUserDto>));
            var routeGroup = endpoints.MapSignedInGroup();

            routeGroup.MapGet("/", async Task<IResult> (IUserManager<TUser> userManager, HttpContext httpContext, IUserMapper<TUser, TUserDto> mapper, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.GetUserAsync(httpContext.User);
                cancellationToken.ThrowIfCancellationRequested();
                return user != null ? TypedResults.Ok(mapper.ToDto(user)) : TypedResults.Unauthorized();
            }).WithName("AccountManagement_Get").WithTags("Account management").WithSummary("Get the current account")
              .Produces<TUserDto>(StatusCodes.Status200OK)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden);

            return endpoints;
        }
    }
}
