namespace RuntimeApps.Authentication.Features.RateLimiting.Models {
    /// <summary>The outcome of counting one attempt.</summary>
    /// <param name="IsAllowed">False when the request must be answered with 429 Too Many Requests.</param>
    /// <param name="RetryAfter">How long the caller should wait, when the limiter knows. Sent as <c>Retry-After</c>.</param>
    public readonly record struct AuthenticationRateLimitResult(bool IsAllowed, TimeSpan? RetryAfter = null) {
        public static AuthenticationRateLimitResult Allowed => new(true);

        public static AuthenticationRateLimitResult Rejected(TimeSpan? retryAfter = null) => new(false, retryAfter);
    }
}
