namespace RuntimeApps.Authentication.Features.RateLimiting.Services {
    /// <summary>
    /// Registered by <c>UseAspNetCoreRateLimiting</c>. When present, the authentication endpoints carry the policy names
    /// of <see cref="Models.AuthenticationRateLimitPolicies"/> as ASP.NET Core rate-limiter metadata.
    /// </summary>
    internal sealed class AspNetCoreRateLimitingMarker;
}
