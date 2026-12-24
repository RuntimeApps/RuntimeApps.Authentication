using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.Features.Account.Models;

namespace RuntimeApps.Authentication.Test {
    /// <summary>TrustedOrigins is a security allowlist, so a malformed entry stops the application at startup.</summary>
    public class CookieSessionOptionsValidationTest {
        private static CookieSessionOptions Resolve(Action<CookieSessionOptions> configure) {
            var services = new ServiceCollection();
            services.AddAuthentication().AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
                .AddCookieAuthenticationSessionIssuer(configure);
            using var provider = services.BuildServiceProvider();
            return provider.GetRequiredService<IOptions<CookieSessionOptions>>().Value;
        }

        private static void AssertRejected(Action<CookieSessionOptions> configure, string expectedMessage) {
            var error = Assert.Throws<OptionsValidationException>(() => Resolve(configure));

            Assert.Contains(expectedMessage, string.Join(" | ", error.Failures));
        }

        [Fact]
        public void Defaults_AreValid_AndTrustOnlyTheApplicationsOwnOrigin() {
            var options = Resolve(null);

            Assert.Empty(options.TrustedOrigins);
        }

        [Theory]
        [InlineData("https://app.example.com")]
        [InlineData("http://localhost:5173")]
        [InlineData("https://app.example.com/")]
        [InlineData("https://APP.example.com:443")]
        [InlineData("https://[::1]:8443")]
        public void WellFormedOrigins_AreAccepted(string origin) =>
            Resolve(options => options.TrustedOrigins.Add(origin));

        [Theory]
        [InlineData("*")]
        [InlineData("app.example.com")]
        [InlineData("https://app.example.com/path")]
        [InlineData("https://user@app.example.com")]
        [InlineData("ftp://app.example.com")]
        [InlineData("https://app.example.com?x=1")]
        [InlineData("https://app.example.com#frag")]
        [InlineData("")]
        [InlineData("  ")]
        [InlineData(null)]
        public void MalformedOrigins_FailStartup(string origin) =>
            AssertRejected(options => options.TrustedOrigins.Add(origin), "TrustedOrigins entry");

        [Theory]
        [InlineData("/api/register/verify")]
        [InlineData("/api/password/forgot")]
        public void ValidTrustedUnauthorizedApis_AreAccepted(string path) =>
            Resolve(options => options.TrustedUnauthorizedApis.Add(path));

        [Theory]
        [InlineData("")]
        [InlineData("api/register/verify")]
        [InlineData(" /api/register/verify")]
        [InlineData("/api/register/verify?token=x")]
        [InlineData("/api/register/verify#fragment")]
        [InlineData(null)]
        public void InvalidTrustedUnauthorizedApis_FailStartup(string path) =>
            AssertRejected(options => options.TrustedUnauthorizedApis.Add(path), "TrustedUnauthorizedApis entry");

        [Fact]
        public void NullTrustedUnauthorizedApis_FailsStartup() =>
            AssertRejected(options => options.TrustedUnauthorizedApis = null, "TrustedUnauthorizedApis must not be null");

        [Fact]
        public void NullOriginList_FailsStartup() =>
            AssertRejected(options => options.TrustedOrigins = null, "TrustedOrigins must not be null");

        [Fact]
        public void MissingScheme_FailsStartup() =>
            AssertRejected(options => options.Scheme = " ", "Scheme is required");

        [Fact]
        public void EveryProblemIsReportedAtOnce() {
            var error = Assert.Throws<OptionsValidationException>(() => Resolve(options => {
                options.Scheme = null;
                options.TrustedOrigins.Add("*");
                options.TrustedOrigins.Add("ftp://x.example");
            }));

            Assert.Equal(3, error.Failures.Count());
        }
    }
}
