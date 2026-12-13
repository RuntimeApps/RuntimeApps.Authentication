using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.EF.DependencyInjection;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.Account.Services;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// Real requests through the ASP.NET Core pipeline with the real JwtBearer handler, real Identity managers and EF stores:
    /// what an API does with an access token whose account changed after the token was issued.
    /// </summary>
    public sealed class JwtSessionValidationTest {
        private const string Password = "P@ssw0rd!Test1";
        private static CancellationToken Token => TestContext.Current.CancellationToken;

        private sealed class Env: IAsyncDisposable {
            public required WebApplication App { get; init; }
            public required SqliteConnection Connection { get; init; }
            public required SymmetricSecurityKey Key { get; init; }
            public HttpClient Client => App.GetTestClient();

            /// <summary>Issues a token the way the library does, for the stored user.</summary>
            public async Task<string> IssueAsync() {
                var response = await Client.PostAsync("/token", null, Token);
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                return await response.Content.ReadAsStringAsync(Token);
            }

            /// <summary>Issues a token with a provider that was given another session version domain.</summary>
            public async Task<string> IssueWithDomainAsync(string domain) {
                var response = await Client.PostAsync("/token-with-domain?domain=" + Uri.EscapeDataString(domain ?? string.Empty), null, Token);
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                return await response.Content.ReadAsStringAsync(Token);
            }

            public async Task<HttpResponseMessage> GetMeAsync(string token) {
                var request = new HttpRequestMessage(HttpMethod.Get, "/me");
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                return await Client.SendAsync(request, Token);
            }

            public async Task WithUserAsync(Func<IServiceProvider, UserManager<IdentityUser>, IdentityUser, Task> action) {
                using var scope = App.Services.CreateScope();
                var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
                await action(scope.ServiceProvider, users, await users.FindByNameAsync("alice"));
            }

            public Task RotateStampAsync() => WithUserAsync((services, _, user) =>
                services.GetRequiredService<ISessionRevocationService<IdentityUser>>().InvalidateAccessTokensAsync(user, "test", Token));

            /// <summary>A token signed with the real key that the library would never issue.</summary>
            public string Mint(params Claim[] claims) {
                var all = new List<Claim> { new(ClaimTypes.NameIdentifier, UserId) };
                all.AddRange(claims);
                var token = new JwtSecurityToken(JwtTestHarness.Issuer, JwtTestHarness.Audience, all,
                    expires: DateTime.UtcNow.AddMinutes(10), signingCredentials: new SigningCredentials(Key, SecurityAlgorithms.HmacSha256));
                return new JwtSecurityTokenHandler().WriteToken(token);
            }

            public string UserId { get; set; }

            public async ValueTask DisposeAsync() {
                await App.DisposeAsync();
                await Connection.DisposeAsync();
            }
        }

        private static async Task<Env> StartAsync(Action<JwtSessionValidationOptions> configureSession = null, Action<JwtBearerOptions> configureJwt = null) {
            var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync(Token);
            var key = JwtTestHarness.HmacKey("k1");
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            builder.Services.AddDbContext<EfIdentityIntegrationTest.StringKeyDbContext>(options => options.UseSqlite(connection));
            var runtime = builder.Services.AddAuthentication(JwtTestHarness.Scheme)
                .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
                .AddEfStores<EfIdentityIntegrationTest.StringKeyDbContext, IdentityUser, IdentityRole, string>()
                .UseJwt(JwtTestHarness.Scheme, options => {
                    JwtTestHarness.ApplyBaseline(options);
                    options.TokenValidationParameters.IssuerSigningKey = key;
                    configureJwt?.Invoke(options);
                });
            if(configureSession != null)
                runtime.AddJwtSessionValidation(JwtTestHarness.Scheme, configureSession);
            builder.Services.AddAuthorization();

            var app = builder.Build();
            app.UseAuthentication();
            app.UseAuthorization();
            app.MapPost("/token", async (UserManager<IdentityUser> users, IJwtProvider<IdentityUser> jwt) =>
                Results.Text((await jwt.GenerateTokenAsync(await users.FindByNameAsync("alice"))).AuthenticationToken));
            app.MapPost("/token-with-domain", async (string domain, UserManager<IdentityUser> users, IUserClaimsPrincipalFactory<IdentityUser> factory,
                IOptionsMonitor<JwtBearerOptions> jwt, IOptions<IdentityOptions> identity) => {
                    var provider = new JwtProvider<IdentityUser, string>(jwt.Get(JwtTestHarness.Scheme), factory, identity.Value, "session_version",
                        string.IsNullOrEmpty(domain) ? null : domain);
                    return Results.Text((await provider.GenerateTokenAsync(await users.FindByNameAsync("alice"))).AuthenticationToken);
                });
            app.MapGet("/me", (ClaimsPrincipal user) => Results.Ok(user.Identity?.Name)).RequireAuthorization();

            await app.StartAsync(Token);
            string userId;
            using(var scope = app.Services.CreateScope()) {
                await scope.ServiceProvider.GetRequiredService<EfIdentityIntegrationTest.StringKeyDbContext>().Database.EnsureCreatedAsync(Token);
                var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
                var user = new IdentityUser {
                    UserName = "alice",
                    Email = "alice@example.com",
                    EmailConfirmed = true
                };
                Assert.True((await users.CreateAsync(user, Password)).Succeeded);
                userId = user.Id;
            }
            return new Env {
                App = app,
                Connection = connection,
                Key = key,
                UserId = userId
            };
        }

        private static async Task AssertRejectedWithoutDetailAsync(HttpResponseMessage response) {
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            // The client learns nothing about why: no description of the session check reaches the response.
            var challenge = string.Join(" ", response.Headers.WwwAuthenticate.Select(header => header.ToString()));
            Assert.DoesNotContain("session", challenge, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("account", challenge, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(string.Empty, await response.Content.ReadAsStringAsync(Token));
        }

        [Fact]
        public async Task ATokenOfAnUnchangedAccount_IsAccepted() {
            await using var env = await StartAsync();

            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(await env.IssueAsync())).StatusCode);
        }

        [Fact]
        public async Task TheTokenCarriesAHashOfTheStamp_NeverTheStampItself() {
            await using var env = await StartAsync();
            var token = new JwtSecurityTokenHandler().ReadJwtToken(await env.IssueAsync());
            string stamp = null;
            await env.WithUserAsync(async (_, users, user) => stamp = await users.GetSecurityStampAsync(user));

            var version = token.Claims.Single(claim => claim.Type == "session_version").Value;

            Assert.NotEqual(stamp, version);
            Assert.DoesNotContain(token.Claims, claim => claim.Value == stamp);
            Assert.DoesNotContain(stamp, token.Payload.SerializeToJson(), StringComparison.Ordinal);
        }

        [Fact]
        public async Task AfterTheStampIsRotated_TheOldToken_Answers401WithoutDetail_AndANewTokenWorks() {
            await using var env = await StartAsync();
            var old = await env.IssueAsync();
            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(old)).StatusCode);

            await env.RotateStampAsync();

            await AssertRejectedWithoutDetailAsync(await env.GetMeAsync(old));
            // What a client does after the 401: obtain a new token (a refresh would issue it) with the current session version.
            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(await env.IssueAsync())).StatusCode);
        }

        [Fact]
        public async Task AfterAPasswordChange_TheOldTokenIsRejected() {
            await using var env = await StartAsync();
            var old = await env.IssueAsync();
            await env.WithUserAsync(async (_, users, user) =>
                Assert.True((await users.ChangePasswordAsync(user, Password, "N3w-P@ssw0rd!Test2")).Succeeded));

            await AssertRejectedWithoutDetailAsync(await env.GetMeAsync(old));
        }

        [Fact]
        public async Task ALockedOutAccount_IsRejected_EvenThoughTheStampDidNotChange() {
            await using var env = await StartAsync();
            var token = await env.IssueAsync();
            await env.WithUserAsync(async (_, users, user) => {
                Assert.True((await users.SetLockoutEnabledAsync(user, true)).Succeeded);
                Assert.True((await users.SetLockoutEndDateAsync(user, DateTimeOffset.UtcNow.AddHours(1))).Succeeded);
            });

            await AssertRejectedWithoutDetailAsync(await env.GetMeAsync(token));
        }

        [Fact]
        public async Task AnAccountTheStatusPolicyNoLongerAllows_IsRejected() {
            await using var env = await StartAsync();
            var token = await env.IssueAsync();
            await env.WithUserAsync(async (_, users, user) => {
                user.EmailConfirmed = false;
                Assert.True((await users.UpdateAsync(user)).Succeeded);
            });

            await AssertRejectedWithoutDetailAsync(await env.GetMeAsync(token));
        }

        [Fact]
        public async Task ADeletedUser_IsRejected() {
            await using var env = await StartAsync();
            var token = await env.IssueAsync();
            await env.WithUserAsync(async (_, users, user) => Assert.True((await users.DeleteAsync(user)).Succeeded));

            await AssertRejectedWithoutDetailAsync(await env.GetMeAsync(token));
        }

        [Fact]
        public async Task ASignedTokenWithoutASessionVersion_IsRejected() {
            await using var env = await StartAsync();

            await AssertRejectedWithoutDetailAsync(await env.GetMeAsync(env.Mint()));
        }

        [Fact]
        public async Task ASignedTokenWithAGuessedSessionVersion_IsRejected() {
            await using var env = await StartAsync();

            await AssertRejectedWithoutDetailAsync(await env.GetMeAsync(env.Mint(new Claim("session_version", "AAAA"))));
        }

        [Fact]
        public async Task WhenDisabled_NoClaimIsIssued_AndATokenOutlivesAStampRotation() {
            await using var env = await StartAsync(options => options.Enabled = false);
            var token = await env.IssueAsync();
            Assert.DoesNotContain(new JwtSecurityTokenHandler().ReadJwtToken(token).Claims, claim => claim.Type == "session_version");

            await env.RotateStampAsync();

            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(token)).StatusCode);
        }

        [Fact]
        public async Task ACustomClaimType_IsIssuedAndChecked() {
            await using var env = await StartAsync(options => options.ClaimType = "sv");
            var token = await env.IssueAsync();
            Assert.Contains(new JwtSecurityTokenHandler().ReadJwtToken(token).Claims, claim => claim.Type == "sv");
            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(token)).StatusCode);

            await env.RotateStampAsync();

            await AssertRejectedWithoutDetailAsync(await env.GetMeAsync(token));
        }

        [Fact]
        public async Task WithACacheDuration_ARevocationIsNotNoticedUntilTheCacheExpires() {
            // Pins the documented cost trade-off: a cached success skips the user lookup, so revocation is delayed.
            await using var env = await StartAsync(options => options.CacheDuration = TimeSpan.FromMinutes(5));
            var token = await env.IssueAsync();
            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(token)).StatusCode);

            await env.RotateStampAsync();

            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(token)).StatusCode);

            // A token that was never checked has no cache entry, so it is judged against the current stamp.
            var unchecked_ = await env.IssueAsync();
            await env.RotateStampAsync();
            await AssertRejectedWithoutDetailAsync(await env.GetMeAsync(unchecked_));
        }

        [Fact]
        public async Task AnApplicationHandler_RunsAfterTheSessionCheck_AndOnlySeesAcceptedTokens() {
            var calls = 0;
            await using var env = await StartAsync(configureJwt: options =>
                options.Events = new JwtBearerEvents { OnTokenValidated = _ => { calls++; return Task.CompletedTask; } });
            var token = await env.IssueAsync();

            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(token)).StatusCode);
            Assert.Equal(1, calls);

            await env.RotateStampAsync();
            Assert.Equal(HttpStatusCode.Unauthorized, (await env.GetMeAsync(token)).StatusCode);
            Assert.Equal(1, calls);
        }

        [Fact]
        public async Task ACustomDomain_AcceptsTokensIssuedByTheLibrary_AndTokensOfTheSameDomain() {
            await using var env = await StartAsync(options => options.Domain = "app-a:");

            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(await env.IssueAsync())).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(await env.IssueWithDomainAsync("app-a:"))).StatusCode);
        }

        [Theory]
        [InlineData("app-b:")]
        [InlineData("app-a")]
        [InlineData("APP-A:")]
        [InlineData(null)]
        public async Task ATokenOfAnotherDomain_IsRejected_WithoutDetail(string tokenDomain) {
            await using var env = await StartAsync(options => options.Domain = "app-a:");

            await AssertRejectedWithoutDetailAsync(await env.GetMeAsync(await env.IssueWithDomainAsync(tokenDomain)));
        }

        [Fact]
        public async Task WithoutAConfiguredDomain_TheDefaultApplies_OnBothSides() {
            await using var env = await StartAsync();

            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(await env.IssueWithDomainAsync(null))).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(await env.IssueWithDomainAsync("runtimeapps.session-version.v1:"))).StatusCode);
            await AssertRejectedWithoutDetailAsync(await env.GetMeAsync(await env.IssueWithDomainAsync("app-b:")));
        }

        [Fact]
        public async Task ACustomDomain_StillStopsWorkingAfterTheStampIsRotated() {
            await using var env = await StartAsync(options => options.Domain = "app-a:");
            var token = await env.IssueAsync();
            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(token)).StatusCode);

            await env.RotateStampAsync();

            await AssertRejectedWithoutDetailAsync(await env.GetMeAsync(token));
        }

        [Theory]
        [InlineData("")]
        [InlineData("   ")]
        public async Task ABlankDomain_FailsStartup(string domain) {
            var error = await Assert.ThrowsAnyAsync<Exception>(() => StartAsync(options => options.Domain = domain));

            Assert.Contains("Domain", error.ToString(), StringComparison.Ordinal);
        }

        [Fact]
        public async Task ATooLongDomain_FailsStartup() {
            var error = await Assert.ThrowsAnyAsync<Exception>(() => StartAsync(options => options.Domain = new string('a', 257)));

            Assert.Contains("Domain", error.ToString(), StringComparison.Ordinal);
        }

        [Fact]
        public async Task ANegativeCacheDuration_FailsStartup() {
            var error = await Assert.ThrowsAnyAsync<Exception>(() => StartAsync(options => options.CacheDuration = TimeSpan.FromSeconds(-1)));

            Assert.Contains("CacheDuration", error.ToString(), StringComparison.Ordinal);
        }
    }
}
