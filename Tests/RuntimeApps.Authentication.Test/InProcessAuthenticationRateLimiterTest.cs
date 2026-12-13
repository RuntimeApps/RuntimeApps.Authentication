using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Services;
using System.Net;

namespace RuntimeApps.Authentication.Test {
    public class InProcessAuthenticationRateLimiterTest {
        private const string Policy = "test-policy";

        private static InProcessAuthenticationRateLimiter Create(int client = 0,
                                                                 int subjectClient = 0,
                                                                 int subject = 0,
                                                                 TimeSpan? window = null) {
            var options = new AuthenticationRateLimitOptions();
            options.Policies[Policy] = new AuthenticationRateLimitPolicyOptions {
                ClientPermitLimit = client,
                SubjectClientPermitLimit = subjectClient,
                SubjectPermitLimit = subject,
                Window = window ?? TimeSpan.FromMinutes(1)
            };
            return new InProcessAuthenticationRateLimiter(Options.Create(options));
        }

        private static AuthenticationRateLimitRequest Request(string ip, string subject = null) =>
            new(Policy, ip == null ? null : IPAddress.Parse(ip), subject);

        private static async Task<bool> Allowed(InProcessAuthenticationRateLimiter limiter, AuthenticationRateLimitRequest request) =>
            (await limiter.AcquireAsync(request, TestContext.Current.CancellationToken)).IsAllowed;

        [Fact]
        public async Task ClientLimit_RejectsRequestsOverTheLimit() {
            using var limiter = Create(client: 3);

            for(var i = 0; i < 3; i++)
                Assert.True(await Allowed(limiter, Request("10.0.0.1")));

            Assert.False(await Allowed(limiter, Request("10.0.0.1")));
            Assert.False(await Allowed(limiter, Request("10.0.0.1")));
        }

        [Fact]
        public async Task ClientLimit_CountsEachAddressSeparately() {
            using var limiter = Create(client: 1);

            Assert.True(await Allowed(limiter, Request("10.0.0.1")));
            Assert.False(await Allowed(limiter, Request("10.0.0.1")));
            Assert.True(await Allowed(limiter, Request("10.0.0.2")));
        }

        [Fact]
        public async Task MissingAddress_SharesOneBucket() {
            using var limiter = Create(client: 1);

            Assert.True(await Allowed(limiter, Request(null)));
            Assert.False(await Allowed(limiter, Request(null)));
        }

        [Fact]
        public async Task Ipv6Addresses_InTheSame64Prefix_ShareABucket() {
            using var limiter = Create(client: 1);

            Assert.True(await Allowed(limiter, Request("2001:db8:1:2:aaaa::1")));
            Assert.False(await Allowed(limiter, Request("2001:db8:1:2:bbbb::2")));
            Assert.True(await Allowed(limiter, Request("2001:db8:1:3::1")));
        }

        [Fact]
        public async Task Ipv4MappedIpv6_IsCountedAsIpv4() {
            using var limiter = Create(client: 1);

            Assert.True(await Allowed(limiter, Request("10.0.0.7")));
            Assert.False(await Allowed(limiter, Request("::ffff:10.0.0.7")));
        }

        [Fact]
        public async Task SubjectClientLimit_IsPerSubjectAndAddress() {
            using var limiter = Create(subjectClient: 2);

            Assert.True(await Allowed(limiter, Request("10.0.0.1", "alice")));
            Assert.True(await Allowed(limiter, Request("10.0.0.1", "alice")));
            Assert.False(await Allowed(limiter, Request("10.0.0.1", "alice")));

            Assert.True(await Allowed(limiter, Request("10.0.0.1", "bob")));
            Assert.True(await Allowed(limiter, Request("10.0.0.2", "alice")));
        }

        [Fact]
        public async Task SubjectLimit_IsACeilingAcrossAddresses() {
            using var limiter = Create(subject: 3);

            Assert.True(await Allowed(limiter, Request("10.0.0.1", "alice")));
            Assert.True(await Allowed(limiter, Request("10.0.0.2", "alice")));
            Assert.True(await Allowed(limiter, Request("10.0.0.3", "alice")));
            Assert.False(await Allowed(limiter, Request("10.0.0.4", "alice")));
            Assert.True(await Allowed(limiter, Request("10.0.0.4", "bob")));
        }

        [Fact]
        public async Task Subject_IsTrimmedAndCaseInsensitive() {
            using var limiter = Create(subject: 1);

            Assert.True(await Allowed(limiter, Request("10.0.0.1", "Alice@Example.com")));
            Assert.False(await Allowed(limiter, Request("10.0.0.2", "  alice@example.COM ")));
        }

        [Fact]
        public async Task BlockedClient_DoesNotUseUpTheSubjectCeiling() {
            using var limiter = Create(client: 1, subject: 2);

            Assert.True(await Allowed(limiter, Request("10.0.0.1", "alice")));
            for(var i = 0; i < 20; i++)
                Assert.False(await Allowed(limiter, Request("10.0.0.1", "alice")));

            // Only one request from the blocked address reached the ceiling, so another caller still has one left.
            Assert.True(await Allowed(limiter, Request("10.0.0.2", "alice")));
            Assert.False(await Allowed(limiter, Request("10.0.0.3", "alice")));
        }

        [Fact]
        public async Task SubjectDimensions_AreSkippedWithoutASubject() {
            using var limiter = Create(subjectClient: 1, subject: 1);

            for(var i = 0; i < 5; i++) {
                Assert.True(await Allowed(limiter, Request("10.0.0.1")));
                Assert.True(await Allowed(limiter, Request("10.0.0.1", "  ")));
            }
        }

        [Fact]
        public async Task VeryLongSubjects_AreAcceptedAndShareABucketAfterTrimming() {
            using var limiter = Create(subject: 1);
            var prefix = new string('a', 256);

            Assert.True(await Allowed(limiter, Request("10.0.0.1", prefix + "x")));
            Assert.False(await Allowed(limiter, Request("10.0.0.2", prefix + "y")));
        }

        [Fact]
        public async Task ZeroLimit_TurnsADimensionOff() {
            using var limiter = Create(client: 0, subjectClient: 0, subject: 0);

            for(var i = 0; i < 50; i++)
                Assert.True(await Allowed(limiter, Request("10.0.0.1", "alice")));
        }

        [Fact]
        public async Task UnknownOrBlankPolicy_IsNotLimited() {
            using var limiter = Create(client: 1);
            var token = TestContext.Current.CancellationToken;

            for(var i = 0; i < 5; i++) {
                Assert.True((await limiter.AcquireAsync(new("not-configured", IPAddress.Loopback), token)).IsAllowed);
                Assert.True((await limiter.AcquireAsync(new(null, IPAddress.Loopback), token)).IsAllowed);
                Assert.True((await limiter.AcquireAsync(new(" ", IPAddress.Loopback), token)).IsAllowed);
            }
        }

        [Fact]
        public async Task PolicyNames_AreCaseInsensitive() {
            using var limiter = Create(client: 1);
            var token = TestContext.Current.CancellationToken;

            Assert.True((await limiter.AcquireAsync(new(Policy.ToUpperInvariant(), IPAddress.Loopback), token)).IsAllowed);
            Assert.False((await limiter.AcquireAsync(new(Policy, IPAddress.Loopback), token)).IsAllowed);
        }

        [Fact]
        public async Task Rejection_CarriesAPositiveRetryAfterWithinTheWindow() {
            using var limiter = Create(client: 1, window: TimeSpan.FromSeconds(30));
            var token = TestContext.Current.CancellationToken;

            await limiter.AcquireAsync(Request("10.0.0.1"), token);
            var rejected = await limiter.AcquireAsync(Request("10.0.0.1"), token);

            Assert.False(rejected.IsAllowed);
            Assert.NotNull(rejected.RetryAfter);
            Assert.InRange(rejected.RetryAfter.Value, TimeSpan.FromMilliseconds(1), TimeSpan.FromSeconds(30));
        }

        [Fact]
        public async Task Allowed_HasNoRetryAfter() {
            using var limiter = Create(client: 5);

            var result = await limiter.AcquireAsync(Request("10.0.0.1"), TestContext.Current.CancellationToken);

            Assert.True(result.IsAllowed);
            Assert.Null(result.RetryAfter);
        }

        [Fact]
        public async Task CancelledToken_ThrowsInsteadOfCounting() {
            using var limiter = Create(client: 1);
            using var cancelled = new CancellationTokenSource();
            await cancelled.CancelAsync();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
                await limiter.AcquireAsync(Request("10.0.0.1"), cancelled.Token));
            Assert.True(await Allowed(limiter, Request("10.0.0.1")));
        }

        [Fact]
        public async Task ConcurrentRequests_NeverExceedTheLimit() {
            using var limiter = Create(client: 10);
            var token = TestContext.Current.CancellationToken;

            var results = await Task.WhenAll(Enumerable.Range(0, 100).Select(async _ =>
                (await limiter.AcquireAsync(Request("10.0.0.1"), token)).IsAllowed));

            Assert.Equal(10, results.Count(allowed => allowed));
        }

        [Fact]
        public void Constructor_RejectsInvalidOptions() {
            var options = new AuthenticationRateLimitOptions();
            options.Policies[Policy] = new AuthenticationRateLimitPolicyOptions { ClientPermitLimit = -1 };

            Assert.Throws<InvalidOperationException>(() => new InProcessAuthenticationRateLimiter(Options.Create(options)));
        }

        [Fact]
        public async Task DefaultLoginPolicy_ThrottlesGuessingOneAccountFromOneAddress() {
            using var limiter = new InProcessAuthenticationRateLimiter(Options.Create(new AuthenticationRateLimitOptions()));
            var token = TestContext.Current.CancellationToken;
            var login = AuthenticationRateLimitPolicies.Login;

            for(var i = 0; i < 5; i++)
                Assert.True((await limiter.AcquireAsync(new(login, IPAddress.Parse("10.0.0.1"), "victim"), token)).IsAllowed);

            Assert.False((await limiter.AcquireAsync(new(login, IPAddress.Parse("10.0.0.1"), "victim"), token)).IsAllowed);
            Assert.True((await limiter.AcquireAsync(new(login, IPAddress.Parse("10.0.0.2"), "victim"), token)).IsAllowed);
        }
    }
}
