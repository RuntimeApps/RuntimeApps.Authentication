using System.Net;

namespace RuntimeApps.Authentication.Features.RateLimiting.Models {
    /// <summary>Describes one attempt that an <see cref="Contracts.IAuthenticationRateLimiter"/> must count.</summary>
    /// <param name="Policy">One of <see cref="AuthenticationRateLimitPolicies"/>.</param>
    /// <param name="ClientAddress">The remote address of the caller, or null when it is unknown.</param>
    /// <param name="Subject">
    /// What the attempt targets, for example the submitted user name or the account id. Null when the policy has no
    /// subject. It is attacker-controlled input: an implementation must bound how much it stores for it.
    /// </param>
    public readonly record struct AuthenticationRateLimitRequest(string Policy, IPAddress ClientAddress, string Subject = null);
}
