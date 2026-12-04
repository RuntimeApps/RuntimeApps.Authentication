using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Shared.Security;

namespace RuntimeApps.Authentication.Features.Account.Services;

/// <summary>
/// Startup validation of the cookie scheme named by <see cref="CookieSessionOptions.Scheme"/>. The application keeps
/// configuring that cookie through <see cref="CookieAuthenticationOptions"/>; this validator only refuses combinations that
/// weaken the session cookie, in every environment. Other cookie schemes of the application are not judged.
/// </summary>
internal sealed class CookieSessionPolicyValidator : IValidateOptions<CookieAuthenticationOptions> {
    private readonly IOptions<CookieSessionOptions> _session;

    public CookieSessionPolicyValidator(IOptions<CookieSessionOptions> session) {
        _session = session;
    }

    public ValidateOptionsResult Validate(string name, CookieAuthenticationOptions options) {
        var scheme = _session.Value.Scheme;
        if(!string.Equals(name, scheme, StringComparison.Ordinal)) return ValidateOptionsResult.Skip;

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
