using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.Common;
using RuntimeApps.Authentication.Endpoints.Session;
using RuntimeApps.Authentication.Endpoints.TwoFactor;
using RuntimeApps.Authentication.Features.Registration.Models;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Extensions;
namespace RuntimeApps.Authentication.Endpoints.Users {
    public static class UserApiEndpointRouteBuilderExtensions {
        /// <summary>Maps the user lookup endpoints (by id and by user name).</summary>
        /// <param name="authorizationPolicy">
        /// Name of the authorization policy for these endpoints. When omitted, the caller must be in the <c>Administrator</c> role.
        /// Authorization on a parent group still applies in addition.
        /// </param>
        /// <remarks>Call <c>MapUserByIdApi</c> or <c>MapUserByNameApi</c> instead to expose only some of these endpoints.</remarks>
        public static IEndpointRouteBuilder MapUserGetApi<TUser, TUserDto>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class
            where TUserDto : class {
            endpoints.MapUserByIdApi<TUser, TUserDto>(authorizationPolicy);
            endpoints.MapUserByNameApi<TUser, TUserDto>(authorizationPolicy);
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
        /// <remarks>Each endpoint also has its own method: <c>MapAdminCreateUserApi</c>, <c>MapAdminTwoFactorApi</c> and <c>MapAdminSessionApi</c>.</remarks>
        public static IEndpointRouteBuilder MapAdminUserApi<TUser, TUserDto, TKey>(this IEndpointRouteBuilder endpoints,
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

            endpoints.MapAdminCreateUserApi<TUser, TUserDto, TKey>(authorizationPolicy);
            if(mapTwoFactorReset && serviceAvailability.IsService(typeof(ITwoFactorManagementService<TUser>)))
                endpoints.MapAdminTwoFactorApi<TUser>(authorizationPolicy);
            if(mapSessionRevocation && serviceAvailability.IsService(typeof(ISessionRevocationService<TUser>)))
                endpoints.MapAdminSessionApi<TUser>(authorizationPolicy);

            return endpoints;
        }

        /// <summary>Maps <c>POST admin/users</c>, which creates a user whose email is already confirmed. No token is issued.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapAdminCreateUserApi<TUser, TUserDto, TKey>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : IdentityUser<TKey>
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            var serviceAvailability = endpoints.ServiceProvider.GetRequiredService<IServiceProviderIsService>();
            if(!serviceAvailability.IsService(typeof(IUserManager<TUser>)) ||
               !serviceAvailability.IsService(typeof(IUserMapper<TUser, TUserDto>)))
                throw new InvalidOperationException("Admin user endpoints require IUserManager and the configured user mapper.");

            var routeGroup = endpoints.MapAdminUsersGroup(authorizationPolicy);

            routeGroup.MapPost("", async Task<IResult> (
                [FromBody] RegisterUserModel<TUserDto> request,
                IUserManager<TUser> userManager,
                [FromServices] IUserMapper<TUser, TUserDto> mapper,
                CancellationToken cancellationToken) => {
                    if(request?.UserInfo == null || string.IsNullOrEmpty(request.Password)) {
                        return ValidationProblemFactory.CreateValidationProblem(
                            "InvalidUser", "User information and password are required.");
                    }

                    cancellationToken.ThrowIfCancellationRequested();
                    var user = mapper.ToUser(request.UserInfo);
                    if(string.IsNullOrWhiteSpace(user.UserName))
                        user.UserName = user.Email;
                    user.EmailConfirmed = true;

                    var result = await userManager.CreateAsync(user, request.Password);
                    if(!result.Succeeded)
                        return result.CreatePublicError();

                    return TypedResults.Ok(mapper.ToDto(user));
                }).WithTags("Administrator APIs").WithSummary("Create a confirmed user").Produces<TUserDto>(StatusCodes.Status200OK)
                  .ProducesValidationProblem(StatusCodes.Status400BadRequest)
                  .Produces(StatusCodes.Status401Unauthorized)
                  .Produces(StatusCodes.Status403Forbidden);

            return endpoints;
        }

        /// <summary>Maps <c>GET {userId}</c>, which looks a user up by id.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapUserByIdApi<TUser, TUserDto>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class
            where TUserDto : class {
            endpoints.RequireServices("User", typeof(IUserManager<TUser>), typeof(IUserMapper<TUser, TUserDto>));
            var routeGroup = endpoints.MapAdministratorGroup(authorizationPolicy);

            routeGroup.MapGet("{userId}", async Task<IResult> ([FromRoute] string userId, IUserManager<TUser> userManager, [FromServices] IUserMapper<TUser, TUserDto> mapper, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByIdAsync(userId);
                cancellationToken.ThrowIfCancellationRequested();
                return user != default ? TypedResults.Ok(mapper.ToDto(user)) : TypedResults.NotFound();
            }).WithTags("Users").WithSummary("Get a user by id").Produces<TUserDto>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }

        /// <summary>Maps <c>GET</c> on the group root with a <c>userName</c> query, which looks a user up by name.</summary>
        /// <param name="authorizationPolicy">Name of the authorization policy. When omitted, the caller must be in the <c>Administrator</c> role.</param>
        public static IEndpointRouteBuilder MapUserByNameApi<TUser, TUserDto>(this IEndpointRouteBuilder endpoints, string authorizationPolicy = null)
            where TUser : class
            where TUserDto : class {
            endpoints.RequireServices("User", typeof(IUserManager<TUser>), typeof(IUserMapper<TUser, TUserDto>));
            var routeGroup = endpoints.MapAdministratorGroup(authorizationPolicy);

            routeGroup.MapGet("/", async Task<IResult> ([FromQuery] string userName, IUserManager<TUser> userManager, [FromServices] IUserMapper<TUser, TUserDto> mapper, CancellationToken cancellationToken) => {
                cancellationToken.ThrowIfCancellationRequested();
                var user = await userManager.FindByNameAsync(userName);
                cancellationToken.ThrowIfCancellationRequested();
                return user != default ? TypedResults.Ok(mapper.ToDto(user)) : TypedResults.NotFound();
            }).WithTags("Users").WithSummary("Find a user by user name").Produces<TUserDto>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status404NotFound);

            return endpoints;
        }
    }
}
