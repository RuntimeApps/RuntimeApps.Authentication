using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Shared.Security;

namespace RuntimeApps.Authentication.Features.Account.Services;

/// <summary>Startup validation of <see cref="CookieSessionOptions"/>. Every problem is reported at once.</summary>
internal sealed class CookieSessionOptionsValidator : IValidateOptions<CookieSessionOptions> {
    public ValidateOptionsResult Validate(string name, CookieSessionOptions options) {
        var failures = new List<string>();

        if(string.IsNullOrWhiteSpace(options.Scheme))
            failures.Add("Cookie session: Scheme is required.");

        if(options.TrustedOrigins == null) {
            failures.Add("Cookie session: TrustedOrigins must not be null.");
        } else {
            foreach(var origin in options.TrustedOrigins) {
                if(!TrustedOriginPolicy.TryNormalize(origin, out _))
                    failures.Add($"Cookie session: TrustedOrigins entry '{origin}' is not valid. Use an absolute http or https origin without a path, query, fragment or user info, for example https://app.example.com.");
            }
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}
