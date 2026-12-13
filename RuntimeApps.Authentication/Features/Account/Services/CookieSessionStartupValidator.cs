using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.Account.Models;

namespace RuntimeApps.Authentication.Features.Account.Services {
    /// <summary>
    /// Fails startup when the cookie session issuer points at a scheme that is not a registered cookie scheme, and makes the
    /// application's cookie settings for that scheme run through <see cref="CookieSessionValidator"/>.
    /// </summary>
    internal sealed class CookieSessionStartupValidator: IHostedService {
        private readonly IOptions<CookieSessionOptions> _session;
        private readonly IAuthenticationSchemeProvider _schemes;
        private readonly IOptionsMonitor<CookieAuthenticationOptions> _cookies;

        public CookieSessionStartupValidator(IOptions<CookieSessionOptions> session, IAuthenticationSchemeProvider schemes,
            IOptionsMonitor<CookieAuthenticationOptions> cookies) {
            _session = session;
            _schemes = schemes;
            _cookies = cookies;
        }

        public async Task StartAsync(CancellationToken cancellationToken) {
            var scheme = _session.Value.Scheme;
            var registered = await _schemes.GetSchemeAsync(scheme);
            if(registered == null || !typeof(CookieAuthenticationHandler).IsAssignableFrom(registered.HandlerType)) {
                throw new InvalidOperationException(
                    $"The cookie session issuer is configured for scheme '{scheme}', but no cookie authentication scheme with that name is registered. Use AddCookieSession, or register it with AddCookie and make CookieSessionOptions.Scheme match.");
            }

            // Reading the options runs every registered validator, including CookieSessionValidator, and throws on failure.
            _ = _cookies.Get(scheme);
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
