using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.RefreshTokens.Models;
using RuntimeApps.Authentication.Shared.Security;

namespace RuntimeApps.Authentication.Features.RefreshTokens.Services;

/// <summary>
/// Validates the attributes of the refresh-token cookie with the same rules as the session cookie. The cookie is always
/// HttpOnly and never sets a Domain, so those two attributes cannot be misconfigured here.
/// </summary>
internal sealed class RefreshTokenCookieOptionsValidator : IValidateOptions<RefreshTokenOptions> {
    public ValidateOptionsResult Validate(string name, RefreshTokenOptions options) {
        var failures = new List<string>();

        if(string.IsNullOrWhiteSpace(options.CookiePath))
            failures.Add("Refresh-token cookie path is required.");
        else if(!options.CookiePath.StartsWith('/'))
            failures.Add("Refresh-token cookie path must start with '/'.");

        foreach(var problem in CookiePolicyRules.Check(options.CookieName, options.CookieSecure, options.CookiePath, null, options.CookieSameSite, httpOnly: true))
            failures.Add($"Refresh-token cookie: {problem}");

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}
