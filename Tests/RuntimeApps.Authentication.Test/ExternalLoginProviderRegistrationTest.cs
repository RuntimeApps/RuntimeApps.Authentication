using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.ExternalLogin.Models;
using RuntimeApps.Authentication.Features.ExternalLogin.Services;

namespace RuntimeApps.Authentication.Test {
    /// <summary>Registration of custom external login providers and the startup check for a provider registered by hand.</summary>
    public class ExternalLoginProviderRegistrationTest {
        [Fact]
        public void AddExternalLoginProvider_RegistersProviderTrustPolicyAndService() {
            var services = new ServiceCollection();

            CreateBuilder(services).AddExternalLoginProvider<TestProvider>();

            Assert.Contains(services, d => d.ServiceType == typeof(IExternalLoginProvider<IdentityUser>) && d.ImplementationType == typeof(TestProvider));
            Assert.Contains(services, d => d.ServiceType == typeof(IExternalLoginEmailTrustPolicy<IdentityUser>)
                && d.ImplementationType == typeof(DefaultExternalLoginEmailTrustPolicy<IdentityUser>));
            Assert.Contains(services, d => d.ServiceType == typeof(IExternalLoginService<IdentityUser>)
                && d.ImplementationType == typeof(ExternalLoginService<IdentityUser, string>));
        }

        [Fact]
        public void AddExternalLoginProvider_CalledTwice_RegistersProviderOnce() {
            var services = new ServiceCollection();

            CreateBuilder(services).AddExternalLoginProvider<TestProvider>().AddExternalLoginProvider<TestProvider>();

            Assert.Single(services, d => d.ServiceType == typeof(IExternalLoginProvider<IdentityUser>));
            Assert.Single(services, d => d.ServiceType == typeof(IExternalLoginEmailTrustPolicy<IdentityUser>));
            Assert.Single(services, d => d.ServiceType == typeof(IExternalLoginService<IdentityUser>));
        }

        [Fact]
        public void AddExternalLoginProvider_TrustPolicyRegisteredEarlier_KeepsIt() {
            var services = new ServiceCollection();
            services.AddScoped(_ => Mock.Of<IExternalLoginEmailTrustPolicy<IdentityUser>>());

            CreateBuilder(services).AddExternalLoginProvider<TestProvider>();

            var policy = Assert.Single(services, d => d.ServiceType == typeof(IExternalLoginEmailTrustPolicy<IdentityUser>));
            Assert.NotNull(policy.ImplementationFactory);
        }

        [Fact]
        public void AddExternalLoginProvider_TwoDifferentProviders_RegistersBoth() {
            var services = new ServiceCollection();

            CreateBuilder(services).AddExternalLoginProvider<TestProvider>().AddExternalLoginProvider<OtherTestProvider>();

            using var provider = services.BuildServiceProvider();
            Assert.Equal(2, provider.GetServices<IExternalLoginProvider<IdentityUser>>().Count());
            Assert.Single(services, d => d.ServiceType == typeof(IExternalLoginService<IdentityUser>));
        }

        [Fact]
        public void AddExternalLoginProvider_WithOptions_ConfiguresTheOptionsType() {
            var services = new ServiceCollection();

            CreateBuilder(services).AddExternalLoginProvider<TestProvider, TestOptions>(o => o.Audience = "client-1");

            using var provider = services.BuildServiceProvider();
            Assert.Equal("client-1", provider.GetRequiredService<IOptions<TestOptions>>().Value.Audience);
            Assert.Contains(services, d => d.ServiceType == typeof(IExternalLoginService<IdentityUser>));
        }

        [Fact]
        public void AddExternalLoginProvider_WithOptions_NullConfigure_Throws() {
            var builder = CreateBuilder(new ServiceCollection());

            Assert.Throws<ArgumentNullException>(() => builder.AddExternalLoginProvider<TestProvider, TestOptions>(null));
        }

        [Fact]
        public async Task Startup_ProviderRegisteredByHandWithoutService_FailsWithActionableMessage() {
            var services = new ServiceCollection();
            CreateBuilder(services);
            services.TryAddEnumerable(ServiceDescriptor.Transient<IExternalLoginProvider<IdentityUser>, TestProvider>());
            using var provider = services.BuildServiceProvider();

            var error = await Assert.ThrowsAsync<InvalidOperationException>(() => RunValidatorAsync(provider));

            Assert.Contains("IExternalLoginService", error.Message);
            Assert.Contains("AddExternalLoginProvider", error.Message);
        }

        [Fact]
        public async Task Startup_ProviderRegisteredWithAddExternalLoginProvider_Succeeds() {
            var services = new ServiceCollection();
            CreateBuilder(services).AddExternalLoginProvider<TestProvider>();
            using var provider = services.BuildServiceProvider();

            await RunValidatorAsync(provider);
        }

        [Fact]
        public async Task Startup_BuiltInProvider_Succeeds() {
            var services = new ServiceCollection();
            CreateBuilder(services).AddGoogleExternalLogin(o => {
                o.ClientId = "client";
                o.ClientSecret = "secret";
            });
            using var provider = services.BuildServiceProvider();

            await RunValidatorAsync(provider);
        }

        [Fact]
        public async Task Startup_NoProvider_Succeeds() {
            var services = new ServiceCollection();
            CreateBuilder(services);
            using var provider = services.BuildServiceProvider();

            await RunValidatorAsync(provider);
        }

        [Fact]
        public async Task Startup_ServiceRegisteredWithoutTrustPolicy_LogsWarning() {
            var logs = new ListLoggerProvider();
            var services = new ServiceCollection();
            services.AddLogging(b => b.AddProvider(logs));
            CreateBuilder(services);
            services.TryAddEnumerable(ServiceDescriptor.Transient<IExternalLoginProvider<IdentityUser>, TestProvider>());
            services.AddScoped(_ => Mock.Of<IExternalLoginService<IdentityUser>>());
            using var provider = services.BuildServiceProvider();

            await RunValidatorAsync(provider);

            var entry = Assert.Single(logs.ValidatorEntries);
            Assert.Equal(LogLevel.Warning, entry.Level);
            Assert.Contains("IExternalLoginEmailTrustPolicy", entry.Message);
        }

        [Fact]
        public async Task Startup_ServiceAndTrustPolicyRegistered_LogsNothing() {
            var logs = new ListLoggerProvider();
            var services = new ServiceCollection();
            services.AddLogging(b => b.AddProvider(logs));
            CreateBuilder(services).AddExternalLoginProvider<TestProvider>();
            using var provider = services.BuildServiceProvider();

            await RunValidatorAsync(provider);

            Assert.Empty(logs.ValidatorEntries);
        }

        [Fact]
        public void AddRuntimeAppsAuthentication_RegistersTheValidatorOnce() {
            var services = new ServiceCollection();
            CreateBuilder(services).AddExternalLoginProvider<TestProvider>().AddExternalLoginProvider<OtherTestProvider>();
            using var provider = services.BuildServiceProvider();

            Assert.Single(provider.GetServices<IHostedService>(), IsValidator);
        }

        private static RuntimeAppsAuthenticationBuilder<IdentityUser, IdentityRole, string> CreateBuilder(IServiceCollection services) {
            services.AddSingleton<IUserStore<IdentityUser>>(Mock.Of<IUserStore<IdentityUser>>());
            services.AddSingleton<IRoleStore<IdentityRole>>(Mock.Of<IRoleStore<IdentityRole>>());
            return services.AddAuthentication().AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>();
        }

        private static bool IsValidator(IHostedService service) =>
            service.GetType().Name.StartsWith("ExternalLoginStartupValidator", StringComparison.Ordinal);

        private static Task RunValidatorAsync(IServiceProvider provider) =>
            provider.GetServices<IHostedService>().Single(IsValidator).StartAsync(CancellationToken.None);

        private sealed class TestProvider: IExternalLoginProvider<IdentityUser> {
            public string Provider => "LINKEDIN";

            public Task<ExternalLoginProviderResult<IdentityUser>> ValidateAsync(string token, CancellationToken cancellationToken = default) =>
                Task.FromResult<ExternalLoginProviderResult<IdentityUser>>(null);
        }

        private sealed class OtherTestProvider: IExternalLoginProvider<IdentityUser> {
            public string Provider => "GITHUB";

            public Task<ExternalLoginProviderResult<IdentityUser>> ValidateAsync(string token, CancellationToken cancellationToken = default) =>
                Task.FromResult<ExternalLoginProviderResult<IdentityUser>>(null);
        }

        private sealed class TestOptions {
            public string Audience { get; set; }
        }

        private sealed class ListLoggerProvider: ILoggerProvider {
            public List<(string Category, LogLevel Level, string Message)> Entries { get; } = [];

            /// <summary>Only what the startup validator logged. Other components, such as data protection, log too.</summary>
            public IEnumerable<(LogLevel Level, string Message)> ValidatorEntries => Entries
                .Where(entry => entry.Category.Contains("ExternalLoginStartupValidator", StringComparison.Ordinal))
                .Select(entry => (entry.Level, entry.Message));

            public ILogger CreateLogger(string categoryName) => new ListLogger(categoryName, Entries);

            public void Dispose() {
            }
        }

        private sealed class ListLogger(string _category, List<(string Category, LogLevel Level, string Message)> _entries): ILogger {
            public IDisposable BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel,
                                    EventId eventId,
                                    TState state,
                                    Exception exception,
                                    Func<TState, Exception, string> formatter) => _entries.Add((_category, logLevel, formatter(state, exception)));
        }
    }
}
