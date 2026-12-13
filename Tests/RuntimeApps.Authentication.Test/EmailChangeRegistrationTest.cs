using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.Features.EmailChange.Contracts;
using RuntimeApps.Authentication.Features.EmailChange.Models;
using RuntimeApps.Authentication.Features.Reauthentication.Services;
using RuntimeApps.Authentication.Features.TwoFactor.Services;

namespace RuntimeApps.Authentication.Test {
    public class EmailChangeRegistrationTest {
        private static ServiceProvider Build(bool withTwoFactor = false, Action<EmailChangeOptions> configure = null) {
            var services = new ServiceCollection();
            services.AddLogging();
            var builder = services.AddAuthentication()
                .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
                .AddVerificationServices()
                .AddEmailChange(configure);
            if(withTwoFactor)
                builder.AddTwoFactor(o => o.Issuer = "Acme");
            return services.BuildServiceProvider();
        }

        [Fact]
        public void AddEmailChange_RegistersTheServiceAndASharedReauthenticator() {
            using var provider = Build();
            var isService = provider.GetRequiredService<IServiceProviderIsService>();

            Assert.True(isService.IsService(typeof(IEmailChangeService<IdentityUser>)));
            Assert.True(isService.IsService(typeof(Reauthenticator<IdentityUser>)));
        }

        [Fact]
        public void AddEmailChange_GivesIdentityTheDefaultTokenProviderItNeedsForChangeEmailTokens() {
            using var provider = Build();

            var identityOptions = provider.GetRequiredService<IOptions<IdentityOptions>>().Value;

            Assert.True(identityOptions.Tokens.ProviderMap.ContainsKey(TokenOptions.DefaultProvider));
        }

        [Fact]
        public void WithTwoFactorToo_TheEmailChangeAndTwoFactorReauthenticationAreBothAvailable() {
            using var provider = Build(withTwoFactor: true);
            var isService = provider.GetRequiredService<IServiceProviderIsService>();

            Assert.True(isService.IsService(typeof(Reauthenticator<IdentityUser>)));
            Assert.True(isService.IsService(typeof(TwoFactorReauthenticator<IdentityUser>)));
        }

        [Fact]
        public void Reauthentication_IsRequiredByDefault_AndTheDeveloperCanTurnItOff() {
            using var byDefault = Build();
            using var off = Build(configure: o => o.RequireReauthentication = false);

            Assert.True(byDefault.GetRequiredService<IOptions<EmailChangeOptions>>().Value.RequireReauthentication);
            Assert.False(off.GetRequiredService<IOptions<EmailChangeOptions>>().Value.RequireReauthentication);
        }
    }
}
