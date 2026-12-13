using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.DependencyInjection;

namespace RuntimeApps.Authentication.Test {
    /// <summary>The session cookie keeps being configured through AddCookie; an unsafe result stops the application at startup.</summary>
    public class CookieSessionPolicyValidationTest {
        private const string Scheme = "app-cookie";

        private static void SecureBaseline(CookieAuthenticationOptions options) {
            options.Cookie.Name = "__Host-app-session";
            options.Cookie.Path = "/";
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.Cookie.SameSite = SameSiteMode.Lax;
        }

        /// <summary>Registers the scheme with a secure baseline plus <paramref name="configure"/>, and the issuer for <paramref name="sessionScheme"/>.</summary>
        private static ServiceProvider Build(Action<CookieAuthenticationOptions> configure,
                                             string sessionScheme = Scheme,
                                             bool applyBaseline = true,
                                             Action<Microsoft.AspNetCore.Authentication.AuthenticationBuilder> extra = null) {
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddDataProtection().UseEphemeralDataProtectionProvider();
            var authentication = services.AddAuthentication(Scheme);
            authentication.AddCookie(Scheme, options => {
                if(applyBaseline)
                    SecureBaseline(options);
                configure?.Invoke(options);
            });
            extra?.Invoke(authentication);
            authentication.AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
                .AddCookieAuthenticationSessionIssuer(options => options.Scheme = sessionScheme);
            return services.BuildServiceProvider();
        }

        private static async Task StartAsync(ServiceProvider provider) {
            foreach(var hosted in provider.GetServices<IHostedService>())
                await hosted.StartAsync(CancellationToken.None);
        }

        private static async Task AssertRejected(Action<CookieAuthenticationOptions> configure, string expectedMessage, bool applyBaseline = true) {
            using var provider = Build(configure, applyBaseline: applyBaseline);

            var error = await Assert.ThrowsAsync<OptionsValidationException>(() => StartAsync(provider));

            Assert.Contains(expectedMessage, string.Join(" | ", error.Failures));
        }

        [Fact]
        public async Task SecureConfiguration_StartsNormally() {
            using var provider = Build(null);

            await StartAsync(provider);
        }

        [Fact]
        public async Task SameSiteNone_WithSecureCookie_IsAllowed() {
            using var provider = Build(options => options.Cookie.SameSite = SameSiteMode.None);

            await StartAsync(provider);
        }

        [Fact]
        public Task AspNetCoreDefaultCookie_FailsStartup() =>
            AssertRejected(null, "Cookie.SecurePolicy must be Always", applyBaseline: false);

        [Theory]
        [InlineData(CookieSecurePolicy.SameAsRequest)]
        [InlineData(CookieSecurePolicy.None)]
        public Task SecurePolicyOtherThanAlways_FailsStartup(CookieSecurePolicy policy) =>
            AssertRejected(options => options.Cookie.SecurePolicy = policy, "Cookie.SecurePolicy must be Always");

        [Fact]
        public Task CookieReadableByScripts_FailsStartup() =>
            AssertRejected(options => options.Cookie.HttpOnly = false, "must be HttpOnly");

        [Fact]
        public Task SameSiteUnspecified_FailsStartup() =>
            AssertRejected(options => options.Cookie.SameSite = SameSiteMode.Unspecified, "SameSite must be Strict, Lax or None");

        [Fact]
        public Task DomainSet_FailsStartup() =>
            AssertRejected(options => {
                options.Cookie.Name = "app-session";
                options.Cookie.Domain = ".example.com";
            }, "Cookie.Domain must not be set");

        [Theory]
        [InlineData("__Host-app-session", "/api")]
        [InlineData("__Host-app-session", null)]
        [InlineData("__host-app-session", "/api")]
        [InlineData("__HOST-app-session", null)]
        public Task HostPrefixWithoutRootPath_FailsStartup(string name, string path) =>
            AssertRejected(options => {
                options.Cookie.Name = name;
                options.Cookie.Path = path;
            }, "requires the path to be set to '/'");

        [Fact]
        public Task HostPrefixWithDomain_FailsStartup() =>
            AssertRejected(options => options.Cookie.Domain = "example.com", "A __Host- cookie must not set a Domain");

        [Theory]
        [InlineData("bad name")]
        [InlineData("bad;name")]
        [InlineData("bad=name")]
        public Task InvalidCookieName_FailsStartup(string name) =>
            AssertRejected(options => options.Cookie.Name = name, "not allowed in a cookie name");

        [Fact]
        public async Task EveryProblemIsReportedAtOnce() {
            using var provider = Build(options => {
                options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
                options.Cookie.HttpOnly = false;
                options.Cookie.SameSite = SameSiteMode.Unspecified;
            });

            var error = await Assert.ThrowsAsync<OptionsValidationException>(() => StartAsync(provider));

            var failures = string.Join(" | ", error.Failures);
            Assert.Contains("Cookie.SecurePolicy must be Always", failures);
            Assert.Contains("must be HttpOnly", failures);
            Assert.Contains("SameSite must be Strict, Lax or None", failures);
        }

        [Fact]
        public async Task OtherCookieSchemes_AreNotJudged() {
            using var provider = Build(null, extra: authentication => authentication.AddCookie("other"));

            await StartAsync(provider);
        }

        [Fact]
        public async Task IssuerSchemeThatIsNotRegistered_FailsStartup() {
            using var provider = Build(null, sessionScheme: "missing");

            var error = await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(provider));

            Assert.Contains("'missing'", error.Message);
            Assert.Contains("AddCookie", error.Message);
        }

        [Fact]
        public async Task IssuerSchemeThatIsNotACookieScheme_FailsStartup() {
            using var provider = Build(null, sessionScheme: "bearer",
                extra: authentication => authentication.AddJwtBearer("bearer", _ => { }));

            var error = await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(provider));

            Assert.Contains("'bearer'", error.Message);
        }
    }
}
