using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.RateLimiting;
using RuntimeApps.Authentication.Endpoints.Security;
using RuntimeApps.Authentication.Features.EmailChange.Contracts;
using RuntimeApps.Authentication.Features.EmailChange.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;
using RuntimeApps.Authentication.Shared.Models;

namespace RuntimeApps.Authentication.Endpoints.EmailChange;

public static class EmailChangeApiEndpointRouteBuilderExtensions {
    /// <summary>
    /// Maps the optional self-service email change for the signed-in account. Call it explicitly to expose it; nothing
    /// else maps it. All three routes require an authenticated user (and a trusted <c>Origin</c> in cookie mode):
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    /// <item><c>POST email/change</c> takes <c>newEmail</c> plus fresh proof of control (<c>currentPassword</c>, or
    /// <c>reauthenticationProvider</c> and <c>reauthenticationToken</c> of a linked provider; not needed when
    /// <c>EmailChangeOptions.RequireReauthentication</c> is turned off) and sends a code to the new address. It answers 202 with a verification handle. The answer is the same when another account holds the address,
    /// so it cannot be used to find out which emails are registered. 400 is an invalid or unchanged address, 403 failed
    /// re-authentication, 423 a locked account, 429 throttled.</item>
    /// <item><c>POST email/change/verify</c> takes the handle and the code. The request must have been started by the same
    /// account. On success the address changes (confirmed) and every session of the account ends, so the user signs in
    /// again; it answers 200. Any other failure is 400 <c>InvalidEmailChange</c>.</item>
    /// <item><c>POST email/change/resend</c> sends a fresh code (202), subject to the resend cooldown and the hourly limit.</item>
    /// </list>
    /// <para>The email does not change before the code is accepted, and a code works once. Requires
    /// <c>AddVerificationServices</c>, <c>AddEmailChange</c>, a verification request store and a verification sender.</para>
    /// </remarks>
    public static IEndpointRouteBuilder MapUpdateEmailApi<TUser, TKey>(this IEndpointRouteBuilder endpoints)
        where TUser : IdentityUser<TKey>
        where TKey : IEquatable<TKey> {
        ArgumentNullException.ThrowIfNull(endpoints);

        var availability = endpoints.ServiceProvider.GetService<IServiceProviderIsService>();
        if(availability == null)
            throw new InvalidOperationException("Email change endpoints require IServiceProviderIsService to validate their dependencies.");
        var missing = new[] {
            typeof(IEmailChangeService<TUser>),
            typeof(IVerificationRequestStore<TKey>),
            typeof(IVerificationSender<TUser, TKey>),
            typeof(IUserManager<TUser>)
        }.Where(type => !availability.IsService(type)).ToArray();
        if(missing.Length > 0)
            throw new InvalidOperationException(
                "Email change endpoints require AddVerificationServices(), AddEmailChange(), a persistent verification request " +
                "store, and a verification sender. Missing: " + string.Join(", ", missing.Select(type => type.Name)));

        var group = endpoints.MapGroup("").RequireAuthorization().RequireTrustedOriginInCookieMode(endpoints);

        group.MapPost("email/change", async Task<IResult> (
            [FromBody] StartEmailChangeModel request,
            IUserManager<TUser> userManager,
            IEmailChangeService<TUser> service,
            HttpContext httpContext,
            CancellationToken cancellationToken) => {
                // Every request can send an email and a wrong password counts toward lockout, so count per account and
                // client address before any work.
                var limited = await httpContext.CheckRateLimitAsync(AuthenticationRateLimitPolicies.EmailChange, httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier));
                if(limited != null)
                    return limited;
                if(request == null)
                    return ValidationProblemFactory.CreateValidationProblem("InvalidEmail", "A new email address is required.");
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.GetUserAsync(httpContext.User);
                if(user == null)
                    return TypedResults.Unauthorized();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await service.StartAsync(user, request.NewEmail, request, cancellationToken);
                if(!result.Succeeded)
                    return result.CreatePublicError();
                return TypedResults.Accepted((string)null, result);
            }).WithName("EmailChange_Start").WithTags("Account management").WithSummary("Start changing the email address of the current account")
              .Produces<Result<EmailChangeVerificationResponse>>(StatusCodes.Status202Accepted)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden)
              .Produces(StatusCodes.Status423Locked)
              .ProducesProblem(StatusCodes.Status429TooManyRequests)
              .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.EmailChange);

        group.MapPost("email/change/verify", async Task<IResult> (
            [FromBody] VerifyEmailChangeModel request,
            IUserManager<TUser> userManager,
            IEmailChangeService<TUser> service,
            HttpContext httpContext,
            CancellationToken cancellationToken) => {
                // Guessing the code is the attack here. The handle is the subject, so it can be limited per request too.
                var limited = await httpContext.CheckRateLimitAsync(AuthenticationRateLimitPolicies.VerifyEmailChange, request?.VerificationHandle);
                if(limited != null)
                    return limited;
                if(request == null)
                    return ValidationProblemFactory.CreateValidationProblem("InvalidEmailChange", "The email change request is invalid.");
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.GetUserAsync(httpContext.User);
                if(user == null)
                    return TypedResults.Unauthorized();

                cancellationToken.ThrowIfCancellationRequested();
                var result = await service.VerifyAsync(user, request.VerificationHandle, request.Code, cancellationToken);
                if(!result.Succeeded)
                    return result.CreatePublicError();
                return TypedResults.Ok();
            }).WithName("EmailChange_Verify").WithTags("Account management").WithSummary("Complete an email change with the code sent to the new address")
              .Produces(StatusCodes.Status200OK)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden)
              .ProducesProblem(StatusCodes.Status429TooManyRequests)
              .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.VerifyEmailChange);

        group.MapPost("email/change/resend", async Task<IResult> (
            [FromBody] ResendEmailChangeModel request,
            IEmailChangeService<TUser> service,
            HttpContext httpContext,
            CancellationToken cancellationToken) => {
                var limited = await httpContext.CheckRateLimitAsync(AuthenticationRateLimitPolicies.ResendEmailChange, request?.VerificationHandle);
                if(limited != null)
                    return limited;
                if(request == null)
                    return ValidationProblemFactory.CreateValidationProblem("InvalidVerificationHandle", "A verification handle is required.");

                var result = await service.ResendAsync(request.VerificationHandle, cancellationToken);
                if(!result.Succeeded)
                    return result.CreatePublicError();
                return TypedResults.Accepted((string)null, result);
            }).WithName("EmailChange_Resend").WithTags("Account management").WithSummary("Send a new code for a pending email change")
              .Produces<Result<EmailChangeVerificationResponse>>(StatusCodes.Status202Accepted)
              .ProducesValidationProblem(StatusCodes.Status400BadRequest)
              .Produces(StatusCodes.Status401Unauthorized)
              .ProducesProblem(StatusCodes.Status429TooManyRequests)
              .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.ResendEmailChange);

        return endpoints;
    }
}
