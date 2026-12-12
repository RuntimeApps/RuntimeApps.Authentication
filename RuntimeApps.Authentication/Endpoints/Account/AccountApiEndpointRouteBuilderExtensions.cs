using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Endpoints.RateLimiting;
using RuntimeApps.Authentication.Endpoints.RefreshTokens;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.ExternalLogin.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Features.Registration.Contracts;
using RuntimeApps.Authentication.Features.Registration.Models;
using RuntimeApps.Authentication.Endpoints.Users;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Models;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Endpoints.Security;
using RuntimeApps.Authentication.Shared.Extensions;
using RuntimeApps.Authentication.Shared.Models;
namespace RuntimeApps.Authentication.Endpoints.Account {
    public static class AccountApiEndpointRouteBuilderExtensions {
        /// <summary>Maps login and configured external-login endpoints only.</summary>
        public static IEndpointRouteBuilder MapAuthenticationApi<TUser, TUserDto, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            RequireServices(endpoints, "Authentication", typeof(IUserAccountService<TUser>), typeof(IUserMapper<TUser, TUserDto>));
            // Login can be forged too (it would sign the victim in to an account the attacker chose), so it is covered.
            var routeGroup = endpoints.MapGroup("").AllowAnonymous().RequireTrustedOriginInCookieMode(endpoints);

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

            if(endpoints.ServiceProvider.GetService<IServiceProviderIsService>()
                ?.IsService(typeof(IExternalLoginProvider<TUser>)) == true) {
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
            }

            // Mapped only when API two-factor login is registered (AddTwoFactor), like external login above.
            if(endpoints.ServiceProvider.GetService<IServiceProviderIsService>()
                ?.IsService(typeof(ITwoFactorLoginService<TUser>)) == true) {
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
            }

            return endpoints;
        }

        /// <summary>Copies only the challenge fields. Tokens in <paramref name="meta"/> are never exposed here.</summary>
        private static AuthenticationContinuationResponse CreateContinuation(Token meta) =>
            string.IsNullOrEmpty(meta?.TwoFactorChallenge)
                ? new AuthenticationContinuationResponse()
                : new AuthenticationContinuationResponse {
                    TwoFactorChallenge = meta.TwoFactorChallenge,
                    ExpiresAt = meta.TwoFactorExpiresAt,
                    Methods = meta.TwoFactorMethods ?? []
                };

        /// <summary>Maps the user-registration endpoint.</summary>
        public static IEndpointRouteBuilder MapRegistrationApi<TUser, TUserDto, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>, new()
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            RequireServices(endpoints, "Registration",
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
            RequireServices(endpoints, "Verification", typeof(IRegistrationService<TUser, TKey>), typeof(IUserMapper<TUser, TUserDto>), typeof(IVerificationWorkflowService<TUser, TKey>), typeof(IVerificationRequestStore<TKey>), typeof(IVerificationSender<TUser, TKey>));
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
            RequireServices(endpoints, "Account management", required.ToArray());
            var authorizedRouteGroup = endpoints.MapGroup("").RequireAuthorization().RequireTrustedOriginInCookieMode(endpoints);

            authorizedRouteGroup.MapGet("/", async Task<IResult> (IUserManager<TUser> userManager, HttpContext httpContext, IUserMapper<TUser, TUserDto> mapper, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.GetUserAsync(httpContext.User);
                cancellationToken.ThrowIfCancellationRequested();
                return user != null ? TypedResults.Ok(mapper.ToDto(user)) : TypedResults.Unauthorized();
            }).WithName("AccountManagement_Get").WithTags("Account management").WithSummary("Get the current account")
              .Produces<TUserDto>(StatusCodes.Status200OK)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden);

            if(mapChangePassword) {
                authorizedRouteGroup.MapPost("password/change", async Task<IResult> ([FromBody] ChangePasswordModel input, IUserManager<TUser> userManager, IUserPasswordManager<TUser> passwordManager, HttpContext httpContext, CancellationToken cancellationToken, [FromServices] ISessionRevocationService<TUser> sessionRevocation = null, [FromServices] IAuthenticationEventPublisher events = null) => {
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
            }


            if(mapAddPassword) {
                authorizedRouteGroup.MapPost("password", async Task<IResult> ([FromBody] AddPasswordRequest request, IUserManager<TUser> userManager, IUserPasswordManager<TUser> passwordManager, HttpContext httpContext, CancellationToken cancellationToken, [FromServices] ISessionRevocationService<TUser> sessionRevocation = null, [FromServices] IAuthenticationEventPublisher events = null) => {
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
            }


            // Linking is only offered when at least one external login provider is registered.
            if(endpoints.ServiceProvider.GetService<IServiceProviderIsService>()
                ?.IsService(typeof(IExternalLoginService<TUser>)) == true) {
                authorizedRouteGroup.MapGet("logins", async Task<IResult> (IUserManager<TUser> userManager, IExternalLoginService<TUser> externalLoginService, HttpContext httpContext, CancellationToken cancellationToken) => {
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

                authorizedRouteGroup.MapPost("logins/link", async Task<IResult> ([FromBody] LinkExternalLoginModel request, IUserManager<TUser> userManager, IExternalLoginService<TUser> externalLoginService, HttpContext httpContext, CancellationToken cancellationToken) => {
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

                authorizedRouteGroup.MapPost("logins/unlink", async Task<IResult> ([FromBody] UnlinkExternalLoginModel request, IUserManager<TUser> userManager, IExternalLoginService<TUser> externalLoginService, HttpContext httpContext, CancellationToken cancellationToken) => {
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
            }

            // Two-factor management is offered only when AddTwoFactor is registered.
            if(endpoints.ServiceProvider.GetService<IServiceProviderIsService>()
                ?.IsService(typeof(ITwoFactorManagementService<TUser>)) == true) {
                authorizedRouteGroup.MapGet("two-factor", async Task<IResult> (IUserManager<TUser> userManager, ITwoFactorManagementService<TUser> twoFactor, HttpContext httpContext, CancellationToken cancellationToken) => {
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

                authorizedRouteGroup.MapPost("two-factor/methods/{method}/setup", async Task<IResult> (string method, [FromBody] TwoFactorSetupModel request, IUserManager<TUser> userManager, ITwoFactorManagementService<TUser> twoFactor, HttpContext httpContext, CancellationToken cancellationToken) => {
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

                authorizedRouteGroup.MapPost("two-factor/methods/{method}/confirm", async Task<IResult> (string method, [FromBody] TwoFactorConfirmModel request, IUserManager<TUser> userManager, ITwoFactorManagementService<TUser> twoFactor, HttpContext httpContext, CancellationToken cancellationToken) => {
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

                authorizedRouteGroup.MapPost("two-factor/disable", async Task<IResult> ([FromBody] TwoFactorDisableModel request, IUserManager<TUser> userManager, ITwoFactorManagementService<TUser> twoFactor, HttpContext httpContext, CancellationToken cancellationToken) => {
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
            }

            return endpoints;
        }

        private static void RequireServices(IEndpointRouteBuilder endpoints, string feature, params Type[] services) {
            var availability = endpoints.ServiceProvider.GetService<IServiceProviderIsService>();
            var missing = availability == null ? services : services.Where(service => !availability.IsService(service)).ToArray();
            if(missing.Length > 0)
                throw new InvalidOperationException($"{feature} endpoints require these registered services: {string.Join(", ", missing.Select(service => service.Name))}.");
        }

        private static Result<TUserDto, Token> MapResult<TUser, TUserDto, TKey>(Result<TUser, Token> result, IUserMapper<TUser, TUserDto> mapper)
            where TUser : IdentityUser<TKey>
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            return new Result<TUserDto, Token>(result.Code, result.Errors) {
                Data = result.Data != default ? mapper.ToDto(result.Data) : default,
                Meta = result.Meta,
            };
        }
    }
}
