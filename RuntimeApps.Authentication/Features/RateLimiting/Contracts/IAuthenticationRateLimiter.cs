using RuntimeApps.Authentication.Features.RateLimiting.Models;

namespace RuntimeApps.Authentication.Features.RateLimiting.Contracts {
    /// <summary>
    /// Counts attempts against the public authentication endpoints and decides whether one may proceed. Registering an
    /// implementation is optional: when none is registered the library does not throttle by itself, and applications
    /// can rely on their gateway or on ASP.NET Core's rate limiter instead.
    /// <para>
    /// The built-in implementation, added with <c>AddAuthenticationRateLimiter</c>, keeps its counters in process
    /// memory, so every instance of a multi-instance deployment counts separately. For shared limits register your own
    /// implementation (for example one backed by Redis) as a singleton, or enforce the limits at the gateway.
    /// </para>
    /// <para>
    /// Implementations must be safe for concurrent use, must not throw for unknown policy names, and must bound the
    /// memory used for <see cref="AuthenticationRateLimitRequest.Subject"/>, which an attacker controls.
    /// </para>
    /// </summary>
    public interface IAuthenticationRateLimiter {
        /// <summary>Counts <paramref name="request"/> and returns whether it may proceed.</summary>
        ValueTask<AuthenticationRateLimitResult> AcquireAsync(AuthenticationRateLimitRequest request, CancellationToken cancellationToken = default);
    }
}
