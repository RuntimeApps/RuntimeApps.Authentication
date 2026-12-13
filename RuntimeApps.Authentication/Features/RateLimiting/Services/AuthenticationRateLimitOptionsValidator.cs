using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.RateLimiting.Models;

namespace RuntimeApps.Authentication.Features.RateLimiting.Services {
    /// <summary>Reports the first invalid rate-limit setting with its message, instead of a generic failure.</summary>
    internal sealed class AuthenticationRateLimitOptionsValidator: IValidateOptions<AuthenticationRateLimitOptions> {
        public ValidateOptionsResult Validate(string name, AuthenticationRateLimitOptions options) {
            try {
                options.Validate();
                return ValidateOptionsResult.Success;
            }
            catch(InvalidOperationException exception) {
                return ValidateOptionsResult.Fail(exception.Message);
            }
        }
    }
}
