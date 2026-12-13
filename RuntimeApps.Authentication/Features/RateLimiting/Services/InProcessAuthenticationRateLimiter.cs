using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.RateLimiting.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;

namespace RuntimeApps.Authentication.Features.RateLimiting.Services {
    /// <summary>
    /// Fixed-window limiter that keeps its counters in process memory. Each instance of a multi-instance deployment
    /// counts separately, so use a shared implementation or a gateway limit when that matters.
    /// <para>
    /// Keys are bounded: IPv6 clients share a bucket per /64 prefix, and a subject is trimmed, upper-cased, cut to
    /// 256 characters and stored only as a 128-bit hash. The framework drops a bucket once its window has passed
    /// without use, so memory follows the recent attempt rate rather than the number of names ever seen.
    /// </para>
    /// </summary>
    public sealed class InProcessAuthenticationRateLimiter: IAuthenticationRateLimiter, IDisposable {
        private const int MaxSubjectLength = 256;
        private const string UnknownClient = "unknown";

        private readonly Dictionary<string, PolicyLimiters> _policies = new(StringComparer.OrdinalIgnoreCase);

        public InProcessAuthenticationRateLimiter(IOptions<AuthenticationRateLimitOptions> options) {
            ArgumentNullException.ThrowIfNull(options);
            var value = options.Value;
            value.Validate();
            foreach(var (name, policy) in value.Policies)
                _policies[name] = new PolicyLimiters(policy);
        }

        /// <remarks>
        /// The dimensions are checked client first, then subject and client, then subject, stopping at the first
        /// rejection. A caller that is already blocked therefore cannot use up the allowance other callers have for the
        /// same subject. A request that passes an earlier dimension and fails a later one still counts against the earlier.
        /// </remarks>
        public async ValueTask<AuthenticationRateLimitResult> AcquireAsync(AuthenticationRateLimitRequest request, CancellationToken cancellationToken = default) {
            cancellationToken.ThrowIfCancellationRequested();
            if(string.IsNullOrWhiteSpace(request.Policy) || !_policies.TryGetValue(request.Policy, out var policy))
                return AuthenticationRateLimitResult.Allowed;

            var client = ClientKey(request.ClientAddress);
            var retryAfter = await RejectAsync(policy.Client, client, policy.Window, cancellationToken);
            if(retryAfter != null)
                return AuthenticationRateLimitResult.Rejected(retryAfter);

            var subject = SubjectKey(request.Subject);
            if(subject == null)
                return AuthenticationRateLimitResult.Allowed;

            retryAfter = await RejectAsync(policy.SubjectClient, subject + "|" + client, policy.Window, cancellationToken);
            if(retryAfter != null)
                return AuthenticationRateLimitResult.Rejected(retryAfter);

            retryAfter = await RejectAsync(policy.Subject, subject, policy.Window, cancellationToken);
            return retryAfter != null ? AuthenticationRateLimitResult.Rejected(retryAfter) : AuthenticationRateLimitResult.Allowed;
        }

        public void Dispose() {
            foreach(var policy in _policies.Values)
                policy.Dispose();
        }

        private static async ValueTask<TimeSpan?> RejectAsync(PartitionedRateLimiter<string> limiter,
                                                              string key,
                                                              TimeSpan window,
                                                              CancellationToken cancellationToken) {
            if(limiter == null)
                return null;
            using var lease = await limiter.AcquireAsync(key, 1, cancellationToken);
            if(lease.IsAcquired)
                return null;
            return lease.TryGetMetadata(MetadataName.RetryAfter, out var retry) && retry > TimeSpan.Zero ? retry : window;
        }

        private static string ClientKey(IPAddress address) {
            if(address == null)
                return UnknownClient;
            if(address.IsIPv4MappedToIPv6)
                address = address.MapToIPv4();
            if(address.AddressFamily != AddressFamily.InterNetworkV6)
                return address.ToString();

            // One subscriber usually holds a whole /64, so grouping by it stops address rotation from escaping the limit.
            var bytes = address.GetAddressBytes();
            Array.Clear(bytes, 8, 8);
            return new IPAddress(bytes) + "/64";
        }

        private static string SubjectKey(string subject) {
            if(string.IsNullOrWhiteSpace(subject))
                return null;
            var normalized = subject.Trim().ToUpperInvariant();
            if(normalized.Length > MaxSubjectLength)
                normalized = normalized[..MaxSubjectLength];
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
            return Convert.ToHexString(hash.AsSpan(0, 16));
        }

        private static PartitionedRateLimiter<string> CreateLimiter(int permitLimit, TimeSpan window) =>
            permitLimit <= 0
                ? null
                : PartitionedRateLimiter.Create<string, string>(key =>
                    RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions {
                        PermitLimit = permitLimit,
                        Window = window,
                        QueueLimit = 0,
                        AutoReplenishment = true
                    }));

        private sealed class PolicyLimiters: IDisposable {
            public PolicyLimiters(AuthenticationRateLimitPolicyOptions options) {
                Window = options.Window;
                Client = CreateLimiter(options.ClientPermitLimit, options.Window);
                SubjectClient = CreateLimiter(options.SubjectClientPermitLimit, options.Window);
                Subject = CreateLimiter(options.SubjectPermitLimit, options.Window);
            }

            public TimeSpan Window { get; }
            public PartitionedRateLimiter<string> Client { get; }
            public PartitionedRateLimiter<string> SubjectClient { get; }
            public PartitionedRateLimiter<string> Subject { get; }

            public void Dispose() {
                Client?.Dispose();
                SubjectClient?.Dispose();
                Subject?.Dispose();
            }
        }
    }
}
