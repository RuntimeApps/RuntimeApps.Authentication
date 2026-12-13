using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Models;
using System.Text.RegularExpressions;

namespace RuntimeApps.Authentication.Features.TwoFactor.Services {
    /// <summary>
    /// Registered by <c>AddTwoFactor</c>. Fails startup when two-factor authentication is enabled but misconfigured, so
    /// an application cannot start and silently skip or break the second step: a service it depends on is missing, no
    /// method is registered, a method has an invalid or duplicate name, or a delivery method's token provider or code
    /// retention is wrong.
    /// </summary>
    internal sealed class TwoFactorStartupValidator<TUser, TKey>(IServiceProviderIsService availability, IServiceScopeFactory scopeFactory): IHostedService
        where TUser : class
        where TKey : IEquatable<TKey> {
        // \z, not $: "$" would also accept a trailing newline.
        private static readonly Regex NamePattern = new(@"^[a-z][a-z0-9_-]{0,31}\z", RegexOptions.CultureInvariant);

        public Task StartAsync(CancellationToken cancellationToken) {
            ValidateDependencies();
            ValidateMethods();
            return Task.CompletedTask;
        }

        private void ValidateDependencies() {
            if(!availability.IsService(typeof(ITwoFactorChallengeStore<TKey>))) {
                throw new InvalidOperationException(
                    $"Two-factor authentication is enabled but no {nameof(ITwoFactorChallengeStore<TKey>)} is registered. " +
                    "Register a store, for example services.AddTwoFactorChallengeStore<TDbContext, TKey>() from RuntimeApps.Authentication.EF.");
            }

            if(!availability.IsService(typeof(IAuthenticationSessionIssuer<TUser>))) {
                throw new InvalidOperationException(
                    $"Two-factor authentication is enabled but no {nameof(IAuthenticationSessionIssuer<TUser>)} is registered. " +
                    "Add a session issuer, for example AddJwtAuthenticationSessionIssuer() or AddCookieAuthenticationSessionIssuer().");
            }
        }

        private void ValidateMethods() {
            using var scope = scopeFactory.CreateScope();
            var methods = scope.ServiceProvider.GetServices<ITwoFactorMethod<TUser>>().ToArray();
            if(methods.Length == 0)
                throw new InvalidOperationException("Two-factor authentication is enabled but no two-factor method is registered.");

            var identity = scope.ServiceProvider.GetService<IOptions<IdentityOptions>>()?.Value;
            var twoFactor = scope.ServiceProvider.GetService<IOptions<TwoFactorOptions>>()?.Value;
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach(var method in methods) {
                var name = method.Name;
                if(name is null || !NamePattern.IsMatch(name))
                    throw new InvalidOperationException($"Two-factor method '{method.GetType().Name}' has an invalid name. Names must match ^[a-z][a-z0-9_-]{{0,31}}$.");
                if(!names.Add(name))
                    throw new InvalidOperationException($"More than one two-factor method is registered with the name '{name}'.");
                if(method is CodeDeliveryTwoFactorMethod<TUser> delivery)
                    ValidateDeliveryMethod(delivery, name, identity, twoFactor);
            }
        }

        private static void ValidateDeliveryMethod(CodeDeliveryTwoFactorMethod<TUser> method,
                                                   string name,
                                                   IdentityOptions identity,
                                                   TwoFactorOptions twoFactor) {
            var provider = method.TokenProvider;
            if(string.IsNullOrWhiteSpace(provider))
                throw new InvalidOperationException($"Two-factor method '{name}' does not name an Identity token provider.");
            if(identity != null && !identity.Tokens.ProviderMap.ContainsKey(provider)) {
                throw new InvalidOperationException(
                    $"Two-factor method '{name}' needs the Identity token provider '{provider}', which is not registered. " +
                    $"Register it with AddTwoFactorMethod<TMethod, TProvider>(\"{provider}\") or AddDefaultTokenProviders().");
            }

            if(twoFactor != null && twoFactor.UsedCodeRetention < method.CodeValidity) {
                throw new InvalidOperationException(
                    $"Two-factor method '{name}' accepts codes for up to {method.CodeValidity}, but UsedCodeRetention is {twoFactor.UsedCodeRetention}. " +
                    "A used code could be replayed. Raise UsedCodeRetention to at least the code validity.");
            }
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
