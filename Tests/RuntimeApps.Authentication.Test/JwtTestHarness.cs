using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Moq;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.Account.Services;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// Builds a real service provider with <c>UseJwt</c> and runs bearer tokens through the registered JwtBearer scheme,
    /// so tests observe what an API would do with a token, not what a mock says.
    /// </summary>
    internal static class JwtTestHarness {
        public const string Scheme = "jwt";
        public const string Issuer = "test-issuer";
        public const string Audience = "test-audience";

        public static SymmetricSecurityKey HmacKey(string keyId = null, int bytes = 64) =>
            new(RandomNumberGenerator.GetBytes(bytes)) { KeyId = keyId };

        public static RsaSecurityKey RsaKey(string keyId = null, int bits = 2048) =>
            new(RSA.Create(bits)) { KeyId = keyId };

        public static ECDsaSecurityKey EcKey(string keyId = null) =>
            new(ECDsa.Create(ECCurve.NamedCurves.nistP256)) { KeyId = keyId };

        /// <summary>A configuration that passes startup validation except for the signing key, which each test supplies.</summary>
        public static void ApplyBaseline(JwtBearerOptions options) {
            options.RequireHttpsMetadata = false;
            options.RefreshInterval = TimeSpan.FromMinutes(15);
            options.TokenValidationParameters = new TokenValidationParameters {
                ValidateIssuerSigningKey = true,
                ValidateIssuer = true,
                ValidateAudience = true,
                ValidateLifetime = true,
                RequireSignedTokens = true,
                RequireExpirationTime = true,
                ValidIssuer = Issuer,
                ValidAudience = Audience,
                ClockSkew = TimeSpan.Zero
            };
        }

        public static ServiceProvider Build(Action<JwtBearerOptions> configure, ILoggerProvider logs = null) {
            var services = new ServiceCollection();
            services.AddLogging(logging => {
                if(logs != null)
                    logging.AddProvider(logs);
            });
            // These tests are about signatures, keys and algorithms with tokens minted without a user store; the session check
            // (which loads the user) has its own tests in JwtSessionValidationTest.
            services.Configure<JwtSessionValidationOptions>(options => options.Enabled = false);
            services.AddAuthentication(Scheme)
                .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
                .UseJwt(Scheme, options => {
                    ApplyBaseline(options);
                    configure(options);
                });
            return services.BuildServiceProvider();
        }

        /// <summary>The options of the scheme as the application sees them; resolving them runs startup validation.</summary>
        public static JwtBearerOptions OptionsOf(IServiceProvider services) =>
            services.GetRequiredService<IOptionsMonitor<JwtBearerOptions>>().Get(Scheme);

        public static async Task<AuthenticateResult> AuthenticateAsync(IServiceProvider services, string token) {
            using var scope = services.CreateScope();
            var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
            context.Request.Headers.Authorization = "Bearer " + token;
            return await scope.ServiceProvider.GetRequiredService<IAuthenticationService>().AuthenticateAsync(context, Scheme);
        }

        /// <summary>Signs a token directly, so a test can build tokens the library itself would never issue.</summary>
        public static string Mint(SecurityKey key,
                                  string algorithm,
                                  string issuer = Issuer,
                                  string audience = Audience,
                                  DateTime? notBefore = null,
                                  DateTime? expires = null) {
            var token = new JwtSecurityToken(issuer, audience, new[] { new Claim(ClaimTypes.NameIdentifier, "42") },
                notBefore, expires ?? DateTime.UtcNow.AddMinutes(10), new SigningCredentials(key, algorithm));
            return new JwtSecurityTokenHandler().WriteToken(token);
        }

        public static JwtProvider<IdentityUser, string> ProviderFor(IServiceProvider services, params Claim[] extraClaims) {
            var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, "42") };
            claims.AddRange(extraClaims);
            var factory = new Mock<IUserClaimsPrincipalFactory<IdentityUser>>();
            factory.Setup(f => f.CreateAsync(It.IsAny<IdentityUser>()))
                .ReturnsAsync(new ClaimsPrincipal(new ClaimsIdentity(claims, "test")));
            return new JwtProvider<IdentityUser, string>(OptionsOf(services), factory.Object, new IdentityOptions());
        }
    }

    /// <summary>Keeps log entries in memory so a test can assert that a warning was written.</summary>
    internal sealed class CapturingLoggerProvider: ILoggerProvider {
        public List<(LogLevel Level, string Message)> Entries { get; } = new();

        public ILogger CreateLogger(string categoryName) => new CapturingLogger(Entries);

        public void Dispose() { }

        private sealed class CapturingLogger: ILogger {
            private readonly List<(LogLevel Level, string Message)> _entries;

            public CapturingLogger(List<(LogLevel Level, string Message)> entries) => _entries = entries;

            public IDisposable BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel,
                                    EventId eventId,
                                    TState state,
                                    Exception exception,
                                    Func<TState, Exception, string> formatter) =>
                _entries.Add((logLevel, formatter(state, exception)));
        }
    }
}
