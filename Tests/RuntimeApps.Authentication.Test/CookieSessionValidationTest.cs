using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.EF.DependencyInjection;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using System.Net;
using System.Security.Claims;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// Real requests through the ASP.NET Core pipeline with a real cookie handler, real Identity managers, EF stores and
    /// Identity's own security stamp validator, to show what happens to a cookie session when the account changes.
    /// </summary>
    public sealed class CookieSessionValidationTest {
        private const string Password = "P@ssw0rd!Test1";
        private const string CookieName = "__Host-test-session";
        private static CancellationToken Token => TestContext.Current.CancellationToken;

        private sealed class Env: IAsyncDisposable {
            public required WebApplication App { get; init; }
            public required SqliteConnection Connection { get; init; }
            public HttpClient Client => App.GetTestClient();

            public async Task<string> SignInAsync() {
                var response = await Client.PostAsync("/login", null, Token);
                Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
                return Assert.Single(response.Headers.GetValues("Set-Cookie")).Split(';')[0];
            }

            public async Task<HttpResponseMessage> GetMeAsync(string cookie) {
                var request = new HttpRequestMessage(HttpMethod.Get, "/me");
                request.Headers.Add("Cookie", cookie);
                return await Client.SendAsync(request, Token);
            }

            public async Task WithUserAsync(Func<IServiceProvider, UserManager<IdentityUser>, IdentityUser, Task> action) {
                using var scope = App.Services.CreateScope();
                var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
                await action(scope.ServiceProvider, users, await users.FindByNameAsync("alice"));
            }

            public async ValueTask DisposeAsync() {
                await App.DisposeAsync();
                await Connection.DisposeAsync();
            }
        }

        private static async Task<Env> StartAsync(Action<CookieSessionOptions> configure = null, Action<CookieAuthenticationOptions> configureCookie = null, bool registerCookieWithAddCookie = false) {
            var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync(Token);
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
            builder.Services.AddDbContext<EfIdentityIntegrationTest.StringKeyDbContext>(options => options.UseSqlite(connection));
            var authentication = builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme);
            var runtime = authentication
                .AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>()
                .AddEfStores<EfIdentityIntegrationTest.StringKeyDbContext, IdentityUser, IdentityRole, string>();
            if(registerCookieWithAddCookie) {
                authentication.AddCookie(options => {
                    options.Cookie.Name = CookieName;
                    options.Cookie.Path = "/";
                    options.Cookie.HttpOnly = true;
                    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                    options.Cookie.SameSite = SameSiteMode.Lax;
                    options.Events.OnRedirectToLogin = context => { context.Response.StatusCode = StatusCodes.Status401Unauthorized; return Task.CompletedTask; };
                    configureCookie?.Invoke(options);
                });
                runtime.AddCookieAuthenticationSessionIssuer(configure);
            }
            else {
                runtime.AddCookieSession(configure, configureCookie);
            }
            builder.Services.AddAuthorization();

            var app = builder.Build();
            app.UseAuthentication();
            app.UseAuthorization();
            app.MapPost("/login", async (HttpContext context, UserManager<IdentityUser> users, IUserClaimsPrincipalFactory<IdentityUser> factory,
                IOptions<CookieSessionOptions> session) => {
                    var user = await users.FindByNameAsync("alice");
                    await context.SignInAsync(session.Value.Scheme, await factory.CreateAsync(user));
                    return Results.NoContent();
                });
            app.MapGet("/me", (ClaimsPrincipal user) => Results.Ok(user.Identity?.Name)).RequireAuthorization();

            await app.StartAsync(Token);
            using(var scope = app.Services.CreateScope()) {
                await scope.ServiceProvider.GetRequiredService<EfIdentityIntegrationTest.StringKeyDbContext>().Database.EnsureCreatedAsync(Token);
                var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
                Assert.True((await users.CreateAsync(new IdentityUser {
                    UserName = "alice",
                    Email = "alice@example.com",
                    EmailConfirmed = true
                }, Password)).Succeeded);
            }
            return new Env {
                App = app,
                Connection = connection
            };
        }

        private static void EveryRequest(CookieSessionOptions options) => options.ValidationInterval = TimeSpan.Zero;

        [Fact]
        public async Task ASessionOfAnUnchangedAccount_StaysAuthenticated() {
            await using var env = await StartAsync(EveryRequest);
            var cookie = await env.SignInAsync();

            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(cookie)).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(cookie)).StatusCode);
        }

        [Fact]
        public async Task AfterTheSecurityStampIsRotated_TheCookieIsRejected_AndRemoved() {
            await using var env = await StartAsync(EveryRequest);
            var cookie = await env.SignInAsync();
            await env.WithUserAsync((services, _, user) =>
                services.GetRequiredService<ISessionRevocationService<IdentityUser>>().InvalidateAccessTokensAsync(user, "test", Token));

            var response = await env.GetMeAsync(cookie);

            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            // The rejected session's cookie is deleted, not left to be sent again.
            var setCookie = string.Join(";", response.Headers.TryGetValues("Set-Cookie", out var values) ? values : []);
            Assert.Contains("__Host-runtimeapps-session=", setCookie, StringComparison.Ordinal);
            Assert.Contains("1970", setCookie, StringComparison.Ordinal);
        }

        [Fact]
        public async Task AfterAPasswordChange_TheCookieIsRejected() {
            await using var env = await StartAsync(EveryRequest);
            var cookie = await env.SignInAsync();
            await env.WithUserAsync(async (_, users, user) =>
                Assert.True((await users.ChangePasswordAsync(user, Password, "N3w-P@ssw0rd!Test2")).Succeeded));

            Assert.Equal(HttpStatusCode.Unauthorized, (await env.GetMeAsync(cookie)).StatusCode);
        }

        [Fact]
        public async Task ALockedOutAccount_LosesItsSession_EvenThoughTheStampDidNotChange() {
            await using var env = await StartAsync(EveryRequest);
            var cookie = await env.SignInAsync();
            await env.WithUserAsync(async (_, users, user) => {
                Assert.True((await users.SetLockoutEnabledAsync(user, true)).Succeeded);
                Assert.True((await users.SetLockoutEndDateAsync(user, DateTimeOffset.UtcNow.AddHours(1))).Succeeded);
            });

            Assert.Equal(HttpStatusCode.Unauthorized, (await env.GetMeAsync(cookie)).StatusCode);
        }

        [Fact]
        public async Task AnAccountTheStatusPolicyNoLongerAllows_LosesItsSession() {
            await using var env = await StartAsync(EveryRequest);
            var cookie = await env.SignInAsync();
            await env.WithUserAsync(async (_, users, user) => {
                // UpdateAsync does not touch the security stamp; only the account status policy can notice this.
                user.EmailConfirmed = false;
                Assert.True((await users.UpdateAsync(user)).Succeeded);
            });

            Assert.Equal(HttpStatusCode.Unauthorized, (await env.GetMeAsync(cookie)).StatusCode);
        }

        [Fact]
        public async Task WithTheDefaultInterval_AChangeIsNotNoticedUntilTheIntervalElapses() {
            // This pins the documented cost trade-off: validation runs once per interval (Identity's default is 30 minutes).
            await using var env = await StartAsync();
            var cookie = await env.SignInAsync();
            await env.WithUserAsync((services, _, user) =>
                services.GetRequiredService<ISessionRevocationService<IdentityUser>>().InvalidateAccessTokensAsync(user, "test", Token));

            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(cookie)).StatusCode);
        }

        [Fact]
        public async Task WhenSessionValidationIsDisabled_TheCookieSurvivesAStampRotation() {
            await using var env = await StartAsync(options => { options.ValidateSession = false; options.ValidationInterval = TimeSpan.Zero; });
            var cookie = await env.SignInAsync();
            await env.WithUserAsync((services, _, user) =>
                services.GetRequiredService<ISessionRevocationService<IdentityUser>>().InvalidateAccessTokensAsync(user, "test", Token));

            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(cookie)).StatusCode);
        }

        [Fact]
        public async Task AnApplicationHandler_RunsAfterValidation_AndOnlySeesSessionsThatSurvived() {
            var calls = 0;
            await using var env = await StartAsync(EveryRequest, cookie => cookie.Events.OnValidatePrincipal = _ => { calls++; return Task.CompletedTask; });
            var cookie = await env.SignInAsync();

            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(cookie)).StatusCode);
            Assert.Equal(1, calls);

            await env.WithUserAsync((services, _, user) =>
                services.GetRequiredService<ISessionRevocationService<IdentityUser>>().InvalidateAccessTokensAsync(user, "test", Token));
            Assert.Equal(HttpStatusCode.Unauthorized, (await env.GetMeAsync(cookie)).StatusCode);
            Assert.Equal(1, calls);
        }

        [Fact]
        public async Task ACookieSchemeRegisteredWithAddCookie_IsValidatedToo() {
            await using var env = await StartAsync(EveryRequest, registerCookieWithAddCookie: true);
            var cookie = await env.SignInAsync();
            Assert.Equal(HttpStatusCode.OK, (await env.GetMeAsync(cookie)).StatusCode);

            await env.WithUserAsync((services, _, user) =>
                services.GetRequiredService<ISessionRevocationService<IdentityUser>>().InvalidateAccessTokensAsync(user, "test", Token));

            Assert.Equal(HttpStatusCode.Unauthorized, (await env.GetMeAsync(cookie)).StatusCode);
        }

        [Fact]
        public async Task ANegativeValidationInterval_FailsStartup() {
            var error = await Assert.ThrowsAnyAsync<Exception>(() => StartAsync(options => options.ValidationInterval = TimeSpan.FromSeconds(-1)));

            Assert.Contains("ValidationInterval", error.ToString(), StringComparison.Ordinal);
        }
    }
}
