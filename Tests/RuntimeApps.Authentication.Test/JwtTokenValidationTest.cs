using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using RuntimeApps.Authentication.DependencyInjection;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using static RuntimeApps.Authentication.Test.JwtTestHarness;

namespace RuntimeApps.Authentication.Test {
    /// <summary>What an API does with bearer tokens: issued tokens are accepted, every forged or stale variant is rejected.</summary>
    public class JwtTokenValidationTest {
        private static async Task AssertRejectedAsync(IServiceProvider services, string token) {
            var result = await AuthenticateAsync(services, token);
            Assert.False(result.Succeeded);
            // A failure, not just a missing token: the token was examined and refused.
            Assert.NotNull(result.Failure);
        }

        [Theory]
        [InlineData("hmac", SecurityAlgorithms.HmacSha256)]
        [InlineData("rsa", SecurityAlgorithms.RsaSha256)]
        [InlineData("ec", SecurityAlgorithms.EcdsaSha256)]
        public async Task IssuedToken_IsAccepted_AndCarriesKeyIdAndAlgorithm(string kind, string expectedAlgorithm) {
            SecurityKey key = kind switch { "hmac" => HmacKey("k1"), "rsa" => RsaKey("k1"), _ => EcKey("k1") };
            using var services = Build(o => o.TokenValidationParameters.IssuerSigningKey = key);

            var token = await ProviderFor(services).GenerateTokenAsync(new IdentityUser("alice"), TestContext.Current.CancellationToken);

            Assert.True((await AuthenticateAsync(services, token.AuthenticationToken)).Succeeded);
            var header = new JwtSecurityTokenHandler().ReadJwtToken(token.AuthenticationToken).Header;
            Assert.Equal("k1", header.Kid);
            Assert.Equal(expectedAlgorithm, header.Alg);
            Assert.InRange((token.ExpireDate.Value - DateTimeOffset.UtcNow).TotalMinutes, 14, 15.1);
        }

        [Fact]
        public async Task InvalidSignature_IsRejected() {
            var key = HmacKey("k1");
            using var services = Build(o => o.TokenValidationParameters.IssuerSigningKey = key);

            await AssertRejectedAsync(services, Mint(HmacKey("k1"), SecurityAlgorithms.HmacSha256));
        }

        [Fact]
        public async Task WrongIssuer_IsRejected() {
            var key = HmacKey("k1");
            using var services = Build(o => o.TokenValidationParameters.IssuerSigningKey = key);

            await AssertRejectedAsync(services, Mint(key, SecurityAlgorithms.HmacSha256, issuer: "someone-else"));
        }

        [Fact]
        public async Task WrongAudience_IsRejected() {
            var key = HmacKey("k1");
            using var services = Build(o => o.TokenValidationParameters.IssuerSigningKey = key);

            await AssertRejectedAsync(services, Mint(key, SecurityAlgorithms.HmacSha256, audience: "another-api"));
        }

        [Fact]
        public async Task ExpiredToken_IsRejected() {
            var key = HmacKey("k1");
            using var services = Build(o => o.TokenValidationParameters.IssuerSigningKey = key);

            var token = Mint(key, SecurityAlgorithms.HmacSha256, notBefore: DateTime.UtcNow.AddHours(-2), expires: DateTime.UtcNow.AddHours(-1));

            await AssertRejectedAsync(services, token);
        }

        [Fact]
        public async Task UnsignedToken_WithAlgNone_IsRejected() {
            var key = HmacKey("k1");
            using var services = Build(o => o.TokenValidationParameters.IssuerSigningKey = key);
            var expires = DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds();
            var token = Base64UrlEncoder.Encode("{\"alg\":\"none\",\"typ\":\"JWT\"}") + "."
                + Base64UrlEncoder.Encode($"{{\"iss\":\"{Issuer}\",\"aud\":\"{Audience}\",\"exp\":{expires}}}") + ".";

            await AssertRejectedAsync(services, token);
        }

        [Fact]
        public async Task AlgorithmOutsideTheAllowlist_IsRejected_EvenWithTheRightSecret() {
            var key = HmacKey("k1");
            using var services = Build(o => o.TokenValidationParameters.IssuerSigningKey = key);

            await AssertRejectedAsync(services, Mint(key, SecurityAlgorithms.HmacSha512));
        }

        [Fact]
        public async Task AlgorithmConfusion_HmacTokenSignedWithTheRsaPublicKey_IsRejected() {
            var rsa = RsaKey("k1");
            using var services = Build(o => o.TokenValidationParameters.IssuerSigningKey = rsa);
            var publicKeyAsSecret = new SymmetricSecurityKey(rsa.Rsa.ExportSubjectPublicKeyInfo());

            await AssertRejectedAsync(services, Mint(publicKeyAsSecret, SecurityAlgorithms.HmacSha256));
        }

        [Fact]
        public async Task UnknownKeyId_SignedByAnUnknownKey_IsRejected() {
            var key = HmacKey("current");
            using var services = Build(o => o.TokenValidationParameters.IssuerSigningKey = key);

            await AssertRejectedAsync(services, Mint(HmacKey("other"), SecurityAlgorithms.HmacSha256));
        }

        [Fact]
        public async Task ExplicitAlgorithmList_ChoosesTheSigningAlgorithm_AndRejectsTheOthers() {
            var key = HmacKey("k1");
            using var services = Build(o => {
                o.TokenValidationParameters.IssuerSigningKey = key;
                o.TokenValidationParameters.ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha512 };
            });

            var token = await ProviderFor(services).GenerateTokenAsync(new IdentityUser("alice"), TestContext.Current.CancellationToken);

            Assert.Equal(SecurityAlgorithms.HmacSha512, new JwtSecurityTokenHandler().ReadJwtToken(token.AuthenticationToken).Header.Alg);
            Assert.True((await AuthenticateAsync(services, token.AuthenticationToken)).Succeeded);
            await AssertRejectedAsync(services, Mint(key, SecurityAlgorithms.HmacSha256));
        }

        [Fact]
        public async Task IssuedToken_NeverContainsTheSecurityStamp() {
            var key = HmacKey("k1");
            using var services = Build(o => o.TokenValidationParameters.IssuerSigningKey = key);
            var stampType = new IdentityOptions().ClaimsIdentity.SecurityStampClaimType;

            var token = await ProviderFor(services, new Claim(stampType, "super-secret-stamp")).GenerateTokenAsync(new IdentityUser("alice"), TestContext.Current.CancellationToken);

            var jwt = new JwtSecurityTokenHandler().ReadJwtToken(token.AuthenticationToken);
            Assert.DoesNotContain(jwt.Claims, claim => claim.Type == stampType);
            Assert.DoesNotContain("super-secret-stamp", Base64UrlEncoder.Decode(token.AuthenticationToken.Split('.')[1]));
            Assert.Contains(jwt.Claims, claim => claim.Value == "42");
        }

        [Fact]
        public async Task Rotation_TokenOfThePreviousKey_IsAcceptedWhileItIsListed_AndNewTokensUseTheNewKey() {
            var previous = HmacKey("2026-11");
            var current = HmacKey("2026-12");
            using var services = Build(o => {
                o.TokenValidationParameters.IssuerSigningKey = current;
                o.TokenValidationParameters.IssuerSigningKeys = new SecurityKey[] { previous };
            });

            Assert.True((await AuthenticateAsync(services, Mint(previous, SecurityAlgorithms.HmacSha256))).Succeeded);
            var issued = await ProviderFor(services).GenerateTokenAsync(new IdentityUser("alice"), TestContext.Current.CancellationToken);
            Assert.Equal("2026-12", new JwtSecurityTokenHandler().ReadJwtToken(issued.AuthenticationToken).Header.Kid);
            Assert.True((await AuthenticateAsync(services, issued.AuthenticationToken)).Succeeded);
        }

        [Fact]
        public async Task Rotation_TokenOfARemovedKey_IsRejected() {
            var previous = HmacKey("2026-11");
            var current = HmacKey("2026-12");
            using var services = Build(o => o.TokenValidationParameters.IssuerSigningKey = current);

            await AssertRejectedAsync(services, Mint(previous, SecurityAlgorithms.HmacSha256));
        }

        [Fact]
        public async Task Rotation_TokenWithoutKeyId_IsStillCheckedAgainstTheListedKeys() {
            // Tokens issued before key ids were introduced carry no kid header; the key that signed them is later given a KeyId.
            var secret = RandomNumberGenerator.GetBytes(64);
            var tokenWithoutKid = Mint(new SymmetricSecurityKey(secret), SecurityAlgorithms.HmacSha256);
            using var services = Build(o => {
                o.TokenValidationParameters.IssuerSigningKey = HmacKey("2026-12");
                o.TokenValidationParameters.IssuerSigningKeys = new SecurityKey[] { new SymmetricSecurityKey(secret) { KeyId = "legacy" } };
            });

            Assert.True((await AuthenticateAsync(services, tokenWithoutKid)).Succeeded);
        }

        [Fact]
        public async Task Rotation_WorksForAsymmetricKeys() {
            var previous = RsaKey("2026-11");
            var current = RsaKey("2026-12");
            var previousToken = Mint(previous, SecurityAlgorithms.RsaSha256);
            using var overlap = Build(o => {
                o.TokenValidationParameters.IssuerSigningKey = current;
                o.TokenValidationParameters.IssuerSigningKeys = new SecurityKey[] { previous };
            });
            using var afterOverlap = Build(o => o.TokenValidationParameters.IssuerSigningKey = current);

            Assert.True((await AuthenticateAsync(overlap, previousToken)).Succeeded);
            await AssertRejectedAsync(afterOverlap, previousToken);
        }

        [Fact]
        public async Task ConfigurationOverload_BindsTheSettings_AndTheKeyComesFromTheCallback() {
            var key = HmacKey("k1");
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string> {
                ["Authentication:Jwt:RefreshInterval"] = "00:10:00",
                ["Authentication:Jwt:TokenValidationParameters:ValidateIssuerSigningKey"] = "true",
                ["Authentication:Jwt:TokenValidationParameters:ValidateIssuer"] = "true",
                ["Authentication:Jwt:TokenValidationParameters:ValidateAudience"] = "true",
                ["Authentication:Jwt:TokenValidationParameters:ValidateLifetime"] = "true",
                ["Authentication:Jwt:TokenValidationParameters:ValidIssuer"] = Issuer,
                ["Authentication:Jwt:TokenValidationParameters:ValidAudience"] = Audience,
                ["Authentication:Jwt:TokenValidationParameters:ClockSkew"] = "00:00:00"
            }).Build();
            var services = new ServiceCollection();
            services.AddLogging();
            services.Configure<RuntimeApps.Authentication.Features.Account.Models.JwtSessionValidationOptions>(o => o.Enabled = false);
            services.AddAuthentication(Scheme)
                .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
                .UseJwt(Scheme, configuration, options => options.TokenValidationParameters.IssuerSigningKey = key);
            using var provider = services.BuildServiceProvider();

            Assert.Equal(TimeSpan.FromMinutes(10), OptionsOf(provider).RefreshInterval);
            Assert.True((await AuthenticateAsync(provider, Mint(key, SecurityAlgorithms.HmacSha256))).Succeeded);
        }

        [Fact]
        public void AllowedAlgorithms_FollowTheConfiguredKeys_WhenTheApplicationDoesNotListThem() {
            using var symmetric = Build(o => o.TokenValidationParameters.IssuerSigningKey = HmacKey("a"));
            using var asymmetric = Build(o => {
                o.TokenValidationParameters.IssuerSigningKey = RsaKey("a");
                o.TokenValidationParameters.IssuerSigningKeys = new SecurityKey[] { EcKey("b") };
            });

            Assert.Equal(new[] { SecurityAlgorithms.HmacSha256 }, OptionsOf(symmetric).TokenValidationParameters.ValidAlgorithms);
            Assert.Equal(new[] { SecurityAlgorithms.RsaSha256, SecurityAlgorithms.EcdsaSha256 }, OptionsOf(asymmetric).TokenValidationParameters.ValidAlgorithms);
        }

        [Fact]
        public void OtherJwtBearerSchemes_AreNotValidated() {
            var services = new ServiceCollection();
            services.AddLogging();
            var builder = services.AddAuthentication(Scheme).AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>();
            builder.UseJwt(Scheme, options => {
                ApplyBaseline(options);
                options.TokenValidationParameters.IssuerSigningKey = HmacKey("k1");
            });
            builder.Authentication.AddJwtBearer("other", options => options.TokenValidationParameters = new TokenValidationParameters {
                ValidateIssuer = false,
                ValidateAudience = false,
                IssuerSigningKey = HmacKey(bytes: 16)
            });
            using var provider = services.BuildServiceProvider();
            var monitor = provider.GetRequiredService<IOptionsMonitor<JwtBearerOptions>>();

            monitor.Get(Scheme);
            var other = monitor.Get("other");

            Assert.False(other.TokenValidationParameters.ValidateIssuer);
        }
    }
}
