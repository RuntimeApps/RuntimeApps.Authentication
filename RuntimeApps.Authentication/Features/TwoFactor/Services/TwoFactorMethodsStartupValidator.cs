using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Models;

namespace RuntimeApps.Authentication.Features.TwoFactor.Services;

/// <summary>Fails startup when registered two-factor methods have invalid or duplicate names.</summary>
internal sealed class TwoFactorMethodsStartupValidator<TUser>(IServiceScopeFactory scopeFactory) : IHostedService
    where TUser : class {
    // \z, not $: "$" would also accept a trailing newline.
    private static readonly Regex NamePattern = new(@"^[a-z][a-z0-9_-]{0,31}\z", RegexOptions.CultureInvariant);

    public Task StartAsync(CancellationToken cancellationToken) {
        using var scope = scopeFactory.CreateScope();
        var identity = scope.ServiceProvider.GetService<IOptions<IdentityOptions>>()?.Value;
        var twoFactor = scope.ServiceProvider.GetService<IOptions<TwoFactorOptions>>()?.Value;
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var method in scope.ServiceProvider.GetServices<ITwoFactorMethod<TUser>>()) {
            var name = method.Name;
            if(name is null || !NamePattern.IsMatch(name))
                throw new InvalidOperationException($"Two-factor method '{method.GetType().Name}' has an invalid name. Names must match ^[a-z][a-z0-9_-]{{0,31}}$.");
            if(!names.Add(name))
                throw new InvalidOperationException($"More than one two-factor method is registered with the name '{name}'.");
            if(method is CodeDeliveryTwoFactorMethod<TUser> delivery)
                ValidateDeliveryMethod(delivery, name, identity, twoFactor);
        }
        return Task.CompletedTask;
    }

    private static void ValidateDeliveryMethod(CodeDeliveryTwoFactorMethod<TUser> method, string name, IdentityOptions identity, TwoFactorOptions twoFactor) {
        var provider = method.TokenProvider;
        if(string.IsNullOrWhiteSpace(provider))
            throw new InvalidOperationException($"Two-factor method '{name}' does not name an Identity token provider.");
        if(identity != null && !identity.Tokens.ProviderMap.ContainsKey(provider))
            throw new InvalidOperationException(
                $"Two-factor method '{name}' needs the Identity token provider '{provider}', which is not registered. " +
                $"Register it with AddTwoFactorMethod<TMethod, TProvider>(\"{provider}\") or AddDefaultTokenProviders().");
        if(twoFactor != null && twoFactor.UsedCodeRetention < method.CodeValidity)
            throw new InvalidOperationException(
                $"Two-factor method '{name}' accepts codes for up to {method.CodeValidity}, but UsedCodeRetention is {twoFactor.UsedCodeRetention}. " +
                "A used code could be replayed. Raise UsedCodeRetention to at least the code validity.");
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
