using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.Account.Models;

namespace RuntimeApps.Authentication.Features.Account.Services {
    /// <summary>
    /// Makes the session cookie scheme run ASP.NET Core Identity's security stamp validator, and applies the validation interval.
    /// It is a post-configuration so that it runs after the application's own <c>AddCookie</c> settings and chains any
    /// <c>OnValidatePrincipal</c> handler the application added instead of replacing it.
    /// </summary>
    internal sealed class CookieSessionValidationConfiguration(IOptions<CookieSessionOptions> session)
        : IPostConfigureOptions<CookieAuthenticationOptions>, IConfigureOptions<SecurityStampValidatorOptions> {
        public void PostConfigure(string name, CookieAuthenticationOptions options) {
            var settings = session.Value;
            if(!settings.ValidateSession || !string.Equals(name, settings.Scheme, StringComparison.Ordinal))
                return;

            var existing = options.Events.OnValidatePrincipal;
            options.Events.OnValidatePrincipal = async context => {
                // Identity rejects the principal (and signs the session out) when the stamp no longer matches or the
                // account status policy denies the account. The application's own handler only sees a session that survived.
                await SecurityStampValidator.ValidatePrincipalAsync(context);
                if(context.Principal != null && existing != null)
                    await existing(context);
            };
        }

        public void Configure(SecurityStampValidatorOptions options) {
            var interval = session.Value.ValidationInterval;
            if(interval.HasValue)
                options.ValidationInterval = interval.Value;
        }
    }
}
