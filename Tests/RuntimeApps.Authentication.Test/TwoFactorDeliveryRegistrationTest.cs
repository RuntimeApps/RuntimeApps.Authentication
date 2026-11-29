using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Moq;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.Features.TwoFactor.Services;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Test;

/// <summary>Startup checks and registration for delivery methods built on <see cref="CodeDeliveryTwoFactorMethod{TUser}"/>.</summary>
public class TwoFactorDeliveryRegistrationTest {
    public abstract class EmailMethodBase(IUserTwoFactorManager<IdentityUser> twoFactor, IUserTokenManager<IdentityUser> tokens)
        : CodeDeliveryTwoFactorMethod<IdentityUser>(twoFactor, tokens) {
        public override string Name => "email";
        public override string TokenProvider => TokenOptions.DefaultEmailProvider;
        protected override Task<bool> IsDestinationConfirmedAsync(IdentityUser user, CancellationToken cancellationToken) => Task.FromResult(true);
        protected override Task DeliverAsync(IdentityUser user, string code, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    public sealed class EmailMethod(IUserTwoFactorManager<IdentityUser> twoFactor, IUserTokenManager<IdentityUser> tokens) : EmailMethodBase(twoFactor, tokens);

    public sealed class LongLivedEmailMethod(IUserTwoFactorManager<IdentityUser> twoFactor, IUserTokenManager<IdentityUser> tokens) : EmailMethodBase(twoFactor, tokens) {
        public override TimeSpan CodeValidity => TimeSpan.FromHours(1);
    }

    private static ServiceCollection CreateServices() {
        var services = new ServiceCollection();
        services.AddSingleton<IUserStore<IdentityUser>>(Mock.Of<IUserStore<IdentityUser>>());
        services.AddSingleton<IRoleStore<IdentityRole>>(Mock.Of<IRoleStore<IdentityRole>>());
        return services;
    }

    private static RuntimeAppsAuthenticationBuilder<IdentityUser, IdentityRole, string> Builder(IServiceCollection services) =>
        services.AddAuthentication().AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>();

    private static Task RunValidatorAsync(IServiceProvider provider) =>
        provider.GetServices<IHostedService>().Single(s => s.GetType().Name.StartsWith("TwoFactorMethodsStartupValidator", StringComparison.Ordinal))
            .StartAsync(CancellationToken.None);

    private static ServiceProvider Build(IServiceCollection services) =>
        services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });

    [Fact]
    public async Task Startup_WithTheTokenProviderRegistered_Passes() {
        var services = CreateServices();
        Builder(services).AddTwoFactor(o => o.Issuer = "Acme")
            .AddTwoFactorTokenProvider<EmailTokenProvider<IdentityUser>>(TokenOptions.DefaultEmailProvider)
            .AddTwoFactorMethod<EmailMethod>();
        using var provider = Build(services);

        await RunValidatorAsync(provider);
    }

    [Fact]
    public async Task Startup_WithoutTheTokenProvider_FailsAndSaysHowToRegisterIt() {
        var services = CreateServices();
        Builder(services).AddTwoFactor(o => o.Issuer = "Acme").AddTwoFactorMethod<EmailMethod>();
        using var provider = Build(services);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => RunValidatorAsync(provider));

        Assert.Contains("'Email'", exception.Message);
        Assert.Contains("AddTwoFactorTokenProvider", exception.Message);
    }

    [Fact]
    public async Task Startup_WhenUsedCodeRetentionIsShorterThanTheCodeValidity_Fails() {
        var services = CreateServices();
        Builder(services).AddTwoFactor(o => { o.Issuer = "Acme"; o.UsedCodeRetention = TimeSpan.FromMinutes(5); })
            .AddTwoFactorTokenProvider<EmailTokenProvider<IdentityUser>>(TokenOptions.DefaultEmailProvider)
            .AddTwoFactorMethod<EmailMethod>();
        using var provider = Build(services);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => RunValidatorAsync(provider));

        Assert.Contains("UsedCodeRetention", exception.Message);
    }

    [Fact]
    public void TheDefaultRetention_CoversTheDefaultCodeValidity() =>
        Assert.True(new RuntimeApps.Authentication.Features.TwoFactor.Models.TwoFactorOptions().UsedCodeRetention >= TimeSpan.FromMinutes(9));

    [Fact]
    public async Task Startup_ACustomMethodWithALongerValidity_NeedsALongerRetention() {
        var services = CreateServices();
        Builder(services).AddTwoFactor(o => o.Issuer = "Acme")
            .AddTwoFactorTokenProvider<EmailTokenProvider<IdentityUser>>(TokenOptions.DefaultEmailProvider)
            .AddTwoFactorMethod<LongLivedEmailMethod>();
        using var provider = Build(services);

        await Assert.ThrowsAsync<InvalidOperationException>(() => RunValidatorAsync(provider));
    }

    [Fact]
    public void TokenProviderRegistration_IsIdempotent_AndDoesNotOverrideAnExistingProvider() {
        var services = CreateServices();
        Builder(services).AddTwoFactor(o => o.Issuer = "Acme")
            .AddTwoFactorTokenProvider<EmailTokenProvider<IdentityUser>>(TokenOptions.DefaultEmailProvider)
            .AddTwoFactorTokenProvider<PhoneNumberTokenProvider<IdentityUser>>(TokenOptions.DefaultEmailProvider);
        using var provider = Build(services);

        var map = provider.GetRequiredService<Microsoft.Extensions.Options.IOptions<IdentityOptions>>().Value.Tokens.ProviderMap;

        Assert.Equal(typeof(EmailTokenProvider<IdentityUser>), map[TokenOptions.DefaultEmailProvider].ProviderType);
    }

    [Fact]
    public void TokenProviderRegistration_RejectsABlankName() {
        var services = CreateServices();
        var builder = Builder(services);

        Assert.ThrowsAny<ArgumentException>(() => builder.AddTwoFactorTokenProvider<EmailTokenProvider<IdentityUser>>(" "));
    }
}
