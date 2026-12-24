using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Shared.Security;

namespace RuntimeApps.Authentication.Features.Account.Services {
    /// <summary>
    /// The single startup validator for the cookie session. It checks <see cref="CookieSessionOptions"/> (scheme, expiry, trusted
    /// origins) and the <see cref="CookieAuthenticationOptions"/> of the session scheme, whoever configured them: the library's
    /// <c>AddCookieSession</c> or the application's own <c>AddCookie</c>. Other cookie schemes of the application are not judged.
    /// Every problem is reported at once, in every environment.
    /// </summary>
    internal sealed class CookieSessionValidator: IValidateOptions<CookieSessionOptions>, IValidateOptions<CookieAuthenticationOptions> {
        private readonly IServiceProvider _services;

        // Resolved lazily: building IOptions<CookieSessionOptions> runs this validator, so asking for it here would be circular.
        public CookieSessionValidator(IServiceProvider services) {
            _services = services;
        }

        public ValidateOptionsResult Validate(string name, CookieSessionOptions options) {
            var failures = new List<string>();

            if(string.IsNullOrWhiteSpace(options.Scheme))
                failures.Add("Cookie session: Scheme is required.");

            if(options.ExpireTimeSpan <= TimeSpan.Zero)
                failures.Add("Cookie session: ExpireTimeSpan must be greater than zero.");

            if(options.ValidationInterval < TimeSpan.Zero)
                failures.Add("Cookie session: ValidationInterval must not be negative.");

            if(options.TrustedUnauthorizedApis == null) {
                failures.Add("Cookie session: TrustedUnauthorizedApis must not be null.");
            }
            else {
                foreach(var path in options.TrustedUnauthorizedApis) {
                    if(string.IsNullOrWhiteSpace(path) || path[0] != '/' ||
                       path.Contains('?') || path.Contains('#') ||
                       !string.Equals(path, path.Trim(), StringComparison.Ordinal)) {
                        failures.Add($"Cookie session: TrustedUnauthorizedApis entry '{path}' is not valid. Use an absolute request path starting with '/' and without a query or fragment, for example /api/register/verify.");
                    }
                }
            }

            if(options.TrustedOrigins == null) {
                failures.Add("Cookie session: TrustedOrigins must not be null.");
            }
            else {
                foreach(var origin in options.TrustedOrigins) {
                    if(!TrustedOriginPolicy.TryNormalize(origin, out _))
                        failures.Add($"Cookie session: TrustedOrigins entry '{origin}' is not valid. Use an absolute http or https origin without a path, query, fragment or user info, for example https://app.example.com.");
                }
            }

            return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
        }

        public ValidateOptionsResult Validate(string name, CookieAuthenticationOptions options) {
            var scheme = _services.GetRequiredService<IOptions<CookieSessionOptions>>().Value.Scheme;
            if(!string.Equals(name, scheme, StringComparison.Ordinal))
                return ValidateOptionsResult.Skip;

            var failures = new List<string>();
            void Add(string message) => failures.Add($"Cookie scheme '{scheme}': {message}");

            var cookie = options.Cookie;
            var secure = cookie.SecurePolicy == CookieSecurePolicy.Always;
            if(!secure)
                Add("Cookie.SecurePolicy must be Always. SameAsRequest and None can issue the session cookie without the Secure attribute, for example when TLS ends at a proxy in front of the application.");
            if(!string.IsNullOrEmpty(cookie.Domain))
                Add("Cookie.Domain must not be set. A Domain makes the browser send the session cookie to every subdomain.");

            foreach(var problem in CookiePolicyRules.Check(cookie.Name, secure, cookie.Path, cookie.Domain, cookie.SameSite, cookie.HttpOnly))
                Add(problem);

            return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
        }
    }
}
