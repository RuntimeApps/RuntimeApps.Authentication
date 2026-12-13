using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.Features.RefreshTokens.Models;

namespace RuntimeApps.Authentication.Test {
    /// <summary>The refresh-token cookie is held to the same attribute rules as the session cookie, and reported all at once.</summary>
    public class RefreshTokenOptionsValidationTest {
        private static RefreshTokenOptions Resolve(Action<RefreshTokenOptions> configure) {
            var services = new ServiceCollection();
            services.AddAuthentication()
                .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
                .AddRefreshToken(configure)
                .AddCookieSession();
            using var provider = services.BuildServiceProvider();
            return provider.GetRequiredService<IOptions<RefreshTokenOptions>>().Value;
        }

        private static void AssertRejected(Action<RefreshTokenOptions> configure, string expectedMessage) {
            var error = Assert.Throws<OptionsValidationException>(() => Resolve(configure));

            Assert.Contains(expectedMessage, string.Join(" | ", error.Failures));
        }

        [Fact]
        public void Defaults_AreValid() => Resolve(options => { });

        [Fact]
        public void SameSiteNone_WithSecureCookie_IsAllowed() =>
            Resolve(options => options.CookieSameSite = SameSiteMode.None);

        [Theory]
        [InlineData("__Host-refresh", "/api")]
        [InlineData("__host-refresh", "/api")]
        [InlineData("__HOST-refresh", "/api")]
        public void HostPrefixWithoutRootPath_FailsStartup(string name, string path) =>
            AssertRejected(options => {
                options.CookieName = name;
                options.CookiePath = path;
            }, "requires the path to be set to '/'");

        [Theory]
        [InlineData("__Host-refresh")]
        [InlineData("__host-refresh")]
        [InlineData("__Secure-refresh")]
        [InlineData("__secure-refresh")]
        public void PrefixedCookieWithoutSecure_FailsStartup(string name) =>
            AssertRejected(options => {
                options.CookieName = name;
                options.CookieSecure = false;
            }, "must be Secure");

        [Fact]
        public void SameSiteNone_WithoutSecure_FailsStartup() =>
            AssertRejected(options => {
                options.CookieName = "refresh";
                options.CookieSameSite = SameSiteMode.None;
                options.CookieSecure = false;
            }, "SameSite=None requires a Secure cookie");

        [Fact]
        public void SameSiteUnspecified_FailsStartup() =>
            AssertRejected(options => options.CookieSameSite = SameSiteMode.Unspecified, "SameSite must be Strict, Lax or None");

        [Theory]
        [InlineData("bad name")]
        [InlineData("bad;name")]
        public void InvalidCookieName_FailsStartup(string name) =>
            AssertRejected(options => options.CookieName = name, "not allowed in a cookie name");

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("  ")]
        public void MissingCookieName_FailsStartup(string name) =>
            AssertRejected(options => options.CookieName = name, "The cookie name is required");

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        public void MissingCookiePath_FailsStartup(string path) =>
            AssertRejected(options => options.CookiePath = path, "cookie path is required");

        [Fact]
        public void CookiePathWithoutLeadingSlash_FailsStartup() =>
            AssertRejected(options => {
                options.CookieName = "refresh";
                options.CookiePath = "api";
            }, "path must start with '/'");

        [Fact]
        public void EveryProblemIsReportedAtOnce() {
            var error = Assert.Throws<OptionsValidationException>(() => Resolve(options => {
                options.CookieName = "__Host-refresh";
                options.CookiePath = "/api";
                options.CookieSecure = false;
                options.CookieSameSite = SameSiteMode.Unspecified;
            }));

            var failures = string.Join(" | ", error.Failures);
            Assert.Contains("must be Secure", failures);
            Assert.Contains("requires the path to be set to '/'", failures);
            Assert.Contains("SameSite must be Strict, Lax or None", failures);
        }
    }
}
