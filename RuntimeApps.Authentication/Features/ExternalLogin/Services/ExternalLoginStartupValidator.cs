using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;

namespace RuntimeApps.Authentication.Features.ExternalLogin.Services {
    /// <summary>
    /// Registered by <c>AddRuntimeAppsAuthentication</c>, so it also covers an <see cref="IExternalLoginProvider{TUser}"/>
    /// registered by hand without any <c>Add...ExternalLogin</c> call. Fails startup when a provider is registered but
    /// <see cref="IExternalLoginService{TUser}"/> is not: the account service would then compose its own service without
    /// an email trust policy, trust no provider email and create a duplicate account for an existing user, and the link,
    /// unlink and list endpoints would not be mapped. Logs a warning when the service is registered without a trust policy.
    /// </summary>
    internal sealed class ExternalLoginStartupValidator<TUser>(IServiceProviderIsService _availability,
                                                               ILogger<ExternalLoginStartupValidator<TUser>> _logger = null): IHostedService
        where TUser : class {
        public Task StartAsync(CancellationToken cancellationToken) {
            if(!_availability.IsService(typeof(IExternalLoginProvider<TUser>)))
                return Task.CompletedTask;

            if(!_availability.IsService(typeof(IExternalLoginService<TUser>)))
                throw new InvalidOperationException(
                    $"An {nameof(IExternalLoginProvider<TUser>)} is registered but {nameof(IExternalLoginService<TUser>)} is not. " +
                    "Without it, provider emails are never trusted, existing users get duplicate accounts and the link and unlink endpoints are not mapped. " +
                    "Register a custom provider with AddExternalLoginProvider<TProvider>() on the RuntimeApps authentication builder, " +
                    "which also registers the email trust policy and the service.");

            if(!_availability.IsService(typeof(IExternalLoginEmailTrustPolicy<TUser>)))
                _logger?.LogWarning(
                    "{Service} is registered without {Policy}. The default external login service then treats every provider email as untrusted. " +
                    "Register a policy, or register the provider with AddExternalLoginProvider<TProvider>().",
                    nameof(IExternalLoginService<TUser>),
                    nameof(IExternalLoginEmailTrustPolicy<TUser>));

            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
