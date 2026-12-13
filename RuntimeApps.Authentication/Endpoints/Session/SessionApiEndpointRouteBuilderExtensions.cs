using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Endpoints.Common;
using RuntimeApps.Authentication.Endpoints.RateLimiting;
using RuntimeApps.Authentication.Endpoints.Security;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.RefreshTokens.Contracts;
using RuntimeApps.Authentication.Features.RefreshTokens.Models;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
using System.Net.Http.Json;
using System.Text.Json;

namespace RuntimeApps.Authentication.Endpoints.Session {
    public static class SessionApiEndpointRouteBuilderExtensions {
        /// <summary>
        /// Maps refresh, current-session logout, and logout-all endpoints. Call <c>MapRefreshApi</c>, <c>MapLogoutApi</c> or
        /// <c>MapLogoutAllApi</c> instead to expose only some of them.
        /// </summary>
        public static IEndpointRouteBuilder MapSessionApi<TUser, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TKey : IEquatable<TKey> {
            RequireSessionServices<TUser, TKey>(endpoints);
            endpoints.MapRefreshApi<TUser, TKey>();
            endpoints.MapLogoutApi<TUser, TKey>();
            endpoints.MapLogoutAllApi<TUser, TKey>();
            return endpoints;
        }

        /// <summary>Maps <c>POST refresh</c>, which rotates the refresh token and renews the session.</summary>
        public static IEndpointRouteBuilder MapRefreshApi<TUser, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TKey : IEquatable<TKey> {
            RequireSessionServices<TUser, TKey>(endpoints);
            // Cookie sessions: a state-changing request must come from this origin or a trusted one, before any other work.
            var routeGroup = endpoints.MapGroup("").RequireTrustedOriginInCookieMode(endpoints);

            routeGroup.MapPost("refresh", async Task<IResult> (HttpContext context,
                IUserManager<TUser> userManager,
                IUserClaimsPrincipalFactory<TUser> principalFactory,
                IRefreshTokenService<TKey> refreshTokenService,
                IServiceProvider services,
                IEnumerable<IAuthenticationSessionIssuer<TUser>> sessionIssuers,
                IOptions<RefreshTokenOptions> options,
                IOptions<CookieSessionOptions> cookieOptions) => {
                    // Throttle per client address before any token or database work.
                    var limited = await context.CheckRateLimitAsync(AuthenticationRateLimitPolicies.Refresh);
                    if(limited != null)
                        return limited;

                    var mode = GetSessionMode(sessionIssuers);
                    var isCookie = mode == AuthenticationSessionMode.Cookie;
                    RefreshTokenRequest request = null;
                    if(!isCookie && context.Request.HasJsonContentType()) {
                        try { request = await context.Request.ReadFromJsonAsync<RefreshTokenRequest>(context.RequestAborted); }
                        catch(JsonException) { return Results.Problem(statusCode: StatusCodes.Status400BadRequest, title: "Invalid request", detail: "The request body is invalid."); }
                    }
                    var suppliedToken = isCookie
                        ? context.Request.Cookies[options.Value.CookieName]
                        : request?.RefreshToken;

                    var session = await refreshTokenService.RotateAsync(suppliedToken, context.RequestAborted);
                    if(session == null)
                        return Results.Unauthorized();

                    var user = await userManager.FindByIdAsync(Convert.ToString(session.UserId, System.Globalization.CultureInfo.InvariantCulture));
                    if(user == null) {
                        await refreshTokenService.RevokeAsync(session.RefreshToken, CancellationToken.None);
                        return Results.Unauthorized();
                    }

                    try {
                        if(isCookie) {
                            var principal = await principalFactory.CreateAsync(user);
                            await context.SignInAsync(cookieOptions.Value.Scheme, principal,
                                new AuthenticationProperties { IsPersistent = cookieOptions.Value.IsPersistent });
                            AppendRefreshCookie(context, options.Value, session.RefreshToken, session.ExpiresAt);
                            return Results.NoContent();
                        }

                        var jwtProvider = services.GetService<IJwtProvider<TUser>>();
                        if(jwtProvider == null) {
                            await refreshTokenService.RevokeAsync(session.RefreshToken, CancellationToken.None);
                            return Results.Problem("JWT authentication is not configured.", statusCode: StatusCodes.Status500InternalServerError);
                        }

                        var accessToken = await jwtProvider.GenerateTokenAsync(user, context.RequestAborted);
                        accessToken.RefreshToken = session.RefreshToken;
                        accessToken.RefreshTokenExpireDate = session.ExpiresAt;
                        accessToken.SessionId = session.SessionId;
                        return Results.Ok(accessToken);
                    }
                    catch {
                        await refreshTokenService.RevokeAsync(session.RefreshToken, CancellationToken.None);
                        throw;
                    }
                })
            .Accepts<RefreshTokenRequest>(true, "application/json")
            .AllowAnonymous()
            .WithName("Session_Refresh")
            .WithTags("Sessions")
            .WithSummary("Refresh the current session")
            .WithDescription("JWT clients send a RefreshTokenRequest JSON body. Cookie clients send the refresh-token cookie; the JSON body is optional for cookie authentication.")
            .Produces<Token>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .Produces(StatusCodes.Status429TooManyRequests)
            .ProducesProblem(StatusCodes.Status500InternalServerError)
            .WithAuthenticationRateLimit(endpoints, AuthenticationRateLimitPolicies.Refresh);

            return endpoints;
        }

        /// <summary>Maps <c>POST logout</c>, which ends the current session.</summary>
        public static IEndpointRouteBuilder MapLogoutApi<TUser, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TKey : IEquatable<TKey> {
            RequireSessionServices<TUser, TKey>(endpoints);
            // Cookie sessions: a state-changing request must come from this origin or a trusted one, before any other work.
            var routeGroup = endpoints.MapGroup("").RequireTrustedOriginInCookieMode(endpoints);

            routeGroup.MapPost("logout", async Task<IResult> (HttpContext context,
                IRefreshTokenService<TKey> refreshTokenService,
                IOptions<RefreshTokenOptions> options,
                IOptions<CookieSessionOptions> cookieOptions,
                IEnumerable<IAuthenticationSessionIssuer<TUser>> sessionIssuers) => {
                    var isCookie = GetSessionMode(sessionIssuers) == AuthenticationSessionMode.Cookie;
                    RefreshTokenRequest request = null;
                    if(!isCookie && context.Request.HasJsonContentType()) {
                        try { request = await context.Request.ReadFromJsonAsync<RefreshTokenRequest>(context.RequestAborted); }
                        catch(JsonException) { return Results.Problem(statusCode: StatusCodes.Status400BadRequest, title: "Invalid request", detail: "The request body is invalid."); }
                    }
                    var token = isCookie
                        ? context.Request.Cookies[options.Value.CookieName]
                        : request?.RefreshToken;
                    await refreshTokenService.RevokeSessionAsync(token, context.RequestAborted);
                    if(isCookie)
                        await context.SignOutAsync(cookieOptions.Value.Scheme);
                    if(isCookie)
                        DeleteRefreshCookie(context, options.Value);
                    return Results.NoContent();
                })
            .Accepts<RefreshTokenRequest>(true, "application/json")
            .AllowAnonymous()
            .WithName("Session_Logout")
            .WithTags("Sessions")
            .WithSummary("Log out the current session")
            .WithDescription("JWT clients send a RefreshTokenRequest JSON body. Cookie clients send the refresh-token cookie; the JSON body is optional for cookie authentication.")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status403Forbidden);

            return endpoints;
        }

        /// <summary>Maps <c>POST logout/all</c>, which ends every session of the signed-in account.</summary>
        public static IEndpointRouteBuilder MapLogoutAllApi<TUser, TKey>(this IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TKey : IEquatable<TKey> {
            RequireSessionServices<TUser, TKey>(endpoints);
            // Cookie sessions: a state-changing request must come from this origin or a trusted one, before any other work.
            var routeGroup = endpoints.MapGroup("").RequireTrustedOriginInCookieMode(endpoints);

            routeGroup.MapPost("logout/all", async Task<IResult> (HttpContext context,
                IUserManager<TUser> userManager,
                ISessionRevocationService<TUser> sessionRevocation,
                IOptions<RefreshTokenOptions> options,
                IOptions<CookieSessionOptions> cookieOptions,
                IEnumerable<IAuthenticationSessionIssuer<TUser>> sessionIssuers) => {
                    var isCookie = GetSessionMode(sessionIssuers) == AuthenticationSessionMode.Cookie;
                    var user = await userManager.GetUserAsync(context.User);
                    if(user == null)
                        return Results.Unauthorized();

                    // Ends every refresh session and rotates the security stamp, so access tokens already issued stop working too.
                    await sessionRevocation.RevokeAllSessionsAsync(user, SessionRevocationReasons.LogoutAll, context.RequestAborted);
                    if(isCookie)
                        await context.SignOutAsync(cookieOptions.Value.Scheme);
                    if(isCookie)
                        DeleteRefreshCookie(context, options.Value);
                    return Results.NoContent();
                }).RequireAuthorization().WithName("Session_LogoutAll").WithTags("Sessions").WithSummary("Log out all sessions")
                  .Produces(StatusCodes.Status204NoContent)
                  .Produces(StatusCodes.Status401Unauthorized)
                  .ProducesProblem(StatusCodes.Status403Forbidden);

            return endpoints;
        }

        /// <summary>
        /// Maps the administrator-only <c>DELETE admin/users/{userId}/sessions</c>. It ends every session of the user: refresh
        /// tokens are revoked and the security stamp is rotated, so issued access tokens and cookie sessions stop working as
        /// well. It returns 204 on success (also when the user had no session) and 404 for an unknown user, and never returns a
        /// token. <c>MapAdminUserApi</c> already maps it, so do not call both for the same route group.
        /// </summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapAdminSessionApi<TUser>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class {
            endpoints.RequireServices("Admin session", typeof(IUserManager<TUser>), typeof(ISessionRevocationService<TUser>));
            var routeGroup = endpoints.MapAdminUsersGroup(authorizationPolicy);

            routeGroup.MapDelete("{userId}/sessions", async Task<IResult> ([FromRoute] string userId, IUserManager<TUser> userManager, ISessionRevocationService<TUser> sessionRevocation, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                if(user == null)
                    return TypedResults.NotFound();

                cancellationToken.ThrowIfCancellationRequested();
                await sessionRevocation.RevokeAllSessionsAsync(user, SessionRevocationReasons.AdministratorRevoked, cancellationToken);
                return TypedResults.NoContent();
            }).WithName("AdminUserSessions_Revoke").WithTags("Administrator APIs").WithSummary("End every session of a user (administrators only)")
              .Produces(StatusCodes.Status204NoContent)
              .Produces(StatusCodes.Status401Unauthorized)
              .Produces(StatusCodes.Status403Forbidden)
              .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        private static void RequireSessionServices<TUser, TKey>(IEndpointRouteBuilder endpoints)
            where TUser : IdentityUser<TKey>
            where TKey : IEquatable<TKey> {
            var availability = endpoints.ServiceProvider.GetService<IServiceProviderIsService>();
            if(availability?.IsService(typeof(IRefreshTokenService<TKey>)) != true)
                throw new InvalidOperationException("Session endpoints require the refresh-token service. Register refresh-token functionality first.");
            if(availability.IsService(typeof(IAuthenticationSessionIssuer<TUser>)) != true)
                throw new InvalidOperationException("Session endpoints require exactly one explicitly registered authentication session issuer.");
        }

        private static AuthenticationSessionMode GetSessionMode<TUser>(IEnumerable<IAuthenticationSessionIssuer<TUser>> issuers) where TUser : class {
            var registered = issuers.Take(2).ToArray();
            if(registered.Length != 1)
                throw new InvalidOperationException("Refresh-token endpoints require exactly one explicitly registered authentication session issuer.");
            if(registered[0].Mode is not (AuthenticationSessionMode.Jwt or AuthenticationSessionMode.Cookie))
                throw new InvalidOperationException("The registered authentication session issuer must explicitly select JWT or cookie mode.");
            return registered[0].Mode;
        }

        private static void DeleteRefreshCookie(HttpContext context, RefreshTokenOptions options) => context.Response.Cookies.Delete(options.CookieName, new CookieOptions {
            Path = options.CookiePath,
            Secure = options.CookieSecure,
            HttpOnly = true,
            SameSite = options.CookieSameSite
        });

        private static void AppendRefreshCookie(HttpContext context,
                                                RefreshTokenOptions options,
                                                string refreshToken,
                                                DateTimeOffset expiresAt) {
            context.Response.Cookies.Append(options.CookieName, refreshToken, new CookieOptions {
                HttpOnly = true,
                Secure = options.CookieSecure,
                SameSite = options.CookieSameSite,
                Path = options.CookiePath,
                Expires = expiresAt
            });
        }
    }
}
