using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.AccountStatus.Contracts;
using RuntimeApps.Authentication.Features.AccountStatus.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using System.Security.Claims;

namespace RuntimeApps.Authentication.Features.Account.Services {
    /// <summary>
    /// Checks every validated access token of one JWT scheme against the user's current security stamp and account status.
    /// It is a post-configuration so that it chains, and does not replace, an <c>OnTokenValidated</c> handler the application added.
    /// </summary>
    /// <remarks>
    /// Fails closed: an unknown user, a missing or mismatching session version and any denial by the account status policy
    /// fail the token. The failure carries no detail in the HTTP response; the client only sees an ordinary 401.
    /// </remarks>
    internal sealed class JwtSessionValidationConfiguration<TUser>(string scheme, IOptions<JwtSessionValidationOptions> options)
        : IPostConfigureOptions<JwtBearerOptions>
        where TUser : class {
        public void PostConfigure(string name, JwtBearerOptions jwt) {
            if(!string.Equals(name, scheme, StringComparison.Ordinal))
                return;

            jwt.Events ??= new JwtBearerEvents();
            var existing = jwt.Events.OnTokenValidated;
            jwt.Events.OnTokenValidated = async context => {
                await ValidateAsync(context);
                // The application's own handler only sees tokens that survived the session check.
                if(context.Result == null && existing != null)
                    await existing(context);
            };
        }

        private async Task ValidateAsync(TokenValidatedContext context) {
            var settings = options.Value;
            if(!settings.Enabled)
                return;

            var principal = context.Principal;
            var claim = principal?.FindFirst(settings.ClaimType)?.Value;
            if(string.IsNullOrEmpty(claim)) {
                context.Fail("The access token has no session version.");
                return;
            }

            var services = context.HttpContext.RequestServices;
            var cache = settings.CacheDuration > TimeSpan.Zero ? services.GetService<IMemoryCache>() : null;
            var subject = principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            var cacheKey = cache != null && !string.IsNullOrEmpty(subject) ? $"runtimeapps:jwt-session:{scheme}:{subject}:{claim}" : null;
            if(cacheKey != null && cache.TryGetValue(cacheKey, out _))
                return;

            var users = services.GetRequiredService<IUserManager<TUser>>();
            var user = await users.GetUserAsync(principal);
            var stamp = user == null ? null : await services.GetRequiredService<IUserSecurityStampManager<TUser>>().GetSecurityStampAsync(user);
            if(!JwtSessionVersion.Matches(claim, stamp, settings.Domain)) {
                context.Fail("The session version of the access token is no longer current.");
                return;
            }

            var policy = services.GetRequiredService<IAccountStatusPolicy<TUser>>();
            var status = await policy.EvaluateAsync(user, AccountStatusPurpose.SessionValidation, context.HttpContext.RequestAborted);
            if(!status.IsAllowed) {
                context.Fail("The account is not allowed to hold a session.");
                return;
            }

            if(cacheKey != null)
                cache.Set(cacheKey, true, settings.CacheDuration);
        }
    }
}
