using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;

namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Services {
    /// <summary>Reports the invalid event setting with its message, instead of a generic failure.</summary>
    internal sealed class AuthenticationEventOptionsValidator: IValidateOptions<AuthenticationEventOptions> {
        public ValidateOptionsResult Validate(string name, AuthenticationEventOptions options) {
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
