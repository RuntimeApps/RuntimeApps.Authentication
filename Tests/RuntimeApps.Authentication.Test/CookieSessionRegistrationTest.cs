using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.Features.Account.Models;
using System.Net;
using System.Security.Claims;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// <c>AddCookieSession</c> registers the cookie scheme with hardened defaults and the session issuer in one call; the
    /// application can adjust the common settings, reach the rest through a callback, and the validator judges the result.
    /// </summary>
    public sealed class CookieSessionRegistrationTest {
        private static ServiceProvider Build(Action<CookieSessionOptions> configure = null, Action<CookieAuthenticationOptions> configureCookie = null,
            Action<AuthenticationBuilder> before = null) {
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddDataProtection().UseEphemeralDataProtectionProvider();
            var authentication = services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme);
            before?.Invoke(authentication);
            authentication.AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>().AddCookieSession(configure, configureCookie);
            return services.BuildServiceProvider();
        }

        private static CookieAuthenticationOptions Cookie(ServiceProvider provider, string scheme = "Cookies") =>
            provider.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(scheme);

        [Fact]
        public void Defaults_AreSecure() {
            using var provider = Build();

            var cookie = Cookie(provider);

            Assert.Equal("__Host-runtimeapps-session", cookie.Cookie.Name);
            Assert.Equal("/", cookie.Cookie.Path);
            Assert.True(cookie.Cookie.HttpOnly);
            Assert.Equal(CookieSecurePolicy.Always, cookie.Cookie.SecurePolicy);
            Assert.Equal(SameSiteMode.Lax, cookie.Cookie.SameSite);
            Assert.Null(cookie.Cookie.Domain);
            Assert.Equal(TimeSpan.FromHours(8), cookie.ExpireTimeSpan);
            Assert.True(cookie.SlidingExpiration);
        }

        [Fact]
        public void CommonSettings_AreAppliedToTheCookie() {
            using var provider = Build(options => {
                options.CookieName = "__Secure-app-session";
                options.SameSite = SameSiteMode.None;
                options.ExpireTimeSpan = TimeSpan.FromMinutes(30);
                options.SlidingExpiration = false;
            });

            var cookie = Cookie(provider);

            Assert.Equal("__Secure-app-session", cookie.Cookie.Name);
            Assert.Equal(SameSiteMode.None, cookie.Cookie.SameSite);
            Assert.Equal(TimeSpan.FromMinutes(30), cookie.ExpireTimeSpan);
            Assert.False(cookie.SlidingExpiration);
        }

        [Fact]
        public void ACustomScheme_IsRegisteredAndConfigured() {
            using var provider = Build(options => options.Scheme = "app-session");

            var cookie = Cookie(provider, "app-session");

            Assert.Equal("__Host-runtimeapps-session", cookie.Cookie.Name);
        }

        [Fact]
        public void TheCookieCallback_RunsAfterTheDefaults() {
            using var provider = Build(configureCookie: cookie => {
                cookie.LoginPath = "/signin";
                cookie.Cookie.Name = "__Host-custom";
            });

            var cookie = Cookie(provider);

            Assert.Equal("/signin", cookie.LoginPath.Value);
            Assert.Equal("__Host-custom", cookie.Cookie.Name);
            Assert.Equal(CookieSecurePolicy.Always, cookie.Cookie.SecurePolicy);
        }

        [Fact]
        public void TheCookieCallback_CannotWeakenTheCookie() {
            using var provider = Build(configureCookie: cookie => {
                cookie.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
                cookie.Cookie.Domain = "example.com";
            });

            var error = Assert.Throws<OptionsValidationException>(() => Cookie(provider));

            var failures = string.Join(" | ", error.Failures);
            Assert.Contains("Cookie.SecurePolicy must be Always", failures);
            Assert.Contains("Cookie.Domain must not be set", failures);
        }

        [Fact]
        public void InvalidSessionSettings_FailStartupTogether() {
            using var provider = Build(options => {
                options.ExpireTimeSpan = TimeSpan.Zero;
                options.TrustedOrigins.Add("*");
            });

            var error = Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IOptions<CookieSessionOptions>>().Value);

            Assert.Equal(2, error.Failures.Count());
        }

        [Fact]
        public void InvalidCookieName_IsRejected() {
            using var provider = Build(options => options.CookieName = "bad name");

            var error = Assert.Throws<OptionsValidationException>(() => Cookie(provider));

            Assert.Contains("not allowed in a cookie name", string.Join(" | ", error.Failures));
        }

        [Fact]
        public void CallingItTwice_Throws() {
            var services = new ServiceCollection();
            var builder = services.AddAuthentication().AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>();
            builder.AddCookieSession();

            var error = Assert.Throws<InvalidOperationException>(() => builder.AddCookieSession());

            Assert.Contains("already called", error.Message);
        }

        [Fact]
        public void RegisteringTheSameSchemeWithAddCookie_Fails() {
            using var provider = Build(before: authentication => authentication.AddCookie());

            Assert.Throws<InvalidOperationException>(() => provider.GetRequiredService<IAuthenticationSchemeProvider>());
        }

        [Fact]
        public async Task InAWebApplication_TheCookieIsIssuedHardened_AndUnauthenticatedRequestsGet401() {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
            builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
                .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
                .AddCookieSession();
            builder.Services.AddAuthorization();
            await using var app = builder.Build();
            app.UseAuthentication();
            app.UseAuthorization();
            app.MapPost("/login", async (HttpContext context) => {
                var identity = new ClaimsIdentity([new Claim(ClaimTypes.Name, "alice")], CookieAuthenticationDefaults.AuthenticationScheme);
                await context.SignInAsync(new ClaimsPrincipal(identity));
                return Results.NoContent();
            });
            app.MapGet("/me", () => Results.Ok()).RequireAuthorization();
            await app.StartAsync(TestContext.Current.CancellationToken);
            var client = app.GetTestClient();

            var anonymous = await client.GetAsync("/me", TestContext.Current.CancellationToken);
            var login = await client.PostAsync("/login", null, TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
            var setCookie = Assert.Single(login.Headers.GetValues("Set-Cookie")).ToLowerInvariant();
            Assert.StartsWith("__host-runtimeapps-session=", setCookie);
            Assert.Contains("secure", setCookie);
            Assert.Contains("httponly", setCookie);
            Assert.Contains("samesite=lax", setCookie);
            Assert.Contains("path=/", setCookie);
            Assert.DoesNotContain("domain=", setCookie);
        }
    }
}
