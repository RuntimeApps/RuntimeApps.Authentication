using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.Security;
using RuntimeApps.Authentication.Features.Account.Models;
using System.Net;
using System.Security.Claims;
using System.Text.Json;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// Runs real requests through the ASP.NET Core pipeline with a real cookie handler and a real CORS policy, to show what the
    /// browser-facing behavior is: the session cookie's attributes, the Origin check on a cookie-authenticated endpoint, and that
    /// a CORS policy allowing an origin does not make that origin trusted.
    /// </summary>
    public sealed class TrustedOriginPipelineTest {
        private const string CookieName = "__Host-test-session";
        private const string OwnOrigin = "http://localhost";
        private const string TrustedOrigin = "https://app.example.test";
        private const string EvilOrigin = "https://evil.example";

        [Fact]
        public async Task SessionCookie_ConfiguredWithTheRequiredSettings_IsIssuedWithTheExpectedAttributes() {
            await using var app = await StartAsync();
            var client = app.GetTestClient();

            var response = await client.PostAsync("/login", null, TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            var setCookie = Assert.Single(response.Headers.GetValues("Set-Cookie")).ToLowerInvariant();
            Assert.StartsWith(CookieName.ToLowerInvariant() + "=", setCookie);
            Assert.Contains("secure", setCookie);
            Assert.Contains("httponly", setCookie);
            Assert.Contains("samesite=lax", setCookie);
            Assert.Contains("path=/", setCookie);
            Assert.DoesNotContain("domain=", setCookie);
        }

        [Theory]
        [InlineData(OwnOrigin)]
        [InlineData(TrustedOrigin)]
        public async Task AuthenticatedPost_FromTheApplicationsOwnOrAConfiguredOrigin_Succeeds(string origin) {
            await using var app = await StartAsync(options => options.TrustedOrigins.Add(TrustedOrigin));
            var client = app.GetTestClient();
            var cookie = await SignInAsync(client);

            var response = await client.SendAsync(Post("/change", cookie, origin), TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        }

        [Fact]
        public async Task AuthenticatedPost_FromAnUntrustedOrigin_Answers403Problem() {
            await using var app = await StartAsync();
            var client = app.GetTestClient();
            var cookie = await SignInAsync(client);

            var response = await client.SendAsync(Post("/change", cookie, EvilOrigin), TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            using var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
            Assert.Equal("forbidden_origin", problem.RootElement.GetProperty("code").GetString());
        }

        [Fact]
        public async Task AuthenticatedPost_WithoutAnOriginHeader_Answers403() {
            await using var app = await StartAsync();
            var client = app.GetTestClient();
            var cookie = await SignInAsync(client);

            var response = await client.SendAsync(Post("/change", cookie, null), TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        }

        [Fact]
        public async Task RouteGroup_RequireTrustedOrigin_ProtectsEveryEndpointInTheGroup() {
            await using var app = await StartAsync();
            var client = app.GetTestClient();
            var cookie = await SignInAsync(client);

            var rejected = await client.SendAsync(Post("/group/change", cookie, EvilOrigin), TestContext.Current.CancellationToken);
            var allowed = await client.SendAsync(Post("/group/change", cookie, OwnOrigin), TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.Forbidden, rejected.StatusCode);
            Assert.Equal(HttpStatusCode.NoContent, allowed.StatusCode);
        }

        [Fact]
        public async Task SafeMethods_AreNotFilteredByOrigin() {
            await using var app = await StartAsync();
            var client = app.GetTestClient();
            var cookie = await SignInAsync(client);
            var request = new HttpRequestMessage(HttpMethod.Get, "/read");
            request.Headers.Add("Cookie", cookie);
            request.Headers.Add("Origin", EvilOrigin);

            var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        [Fact]
        public async Task ACorsPolicyThatAllowsAnOrigin_DoesNotMakeThatOriginTrusted() {
            await using var app = await StartAsync();
            var client = app.GetTestClient();
            var cookie = await SignInAsync(client);

            var response = await client.SendAsync(Post("/change", cookie, EvilOrigin), TestContext.Current.CancellationToken);

            // CORS told the browser that this origin may read the response with credentials ...
            Assert.Equal(EvilOrigin, Assert.Single(response.Headers.GetValues("Access-Control-Allow-Origin")));
            Assert.Equal("true", Assert.Single(response.Headers.GetValues("Access-Control-Allow-Credentials")));
            // ... but the server still refused to act on the request.
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        }

        private static HttpRequestMessage Post(string path, string cookie, string origin) {
            var request = new HttpRequestMessage(HttpMethod.Post, path);
            request.Headers.Add("Cookie", cookie);
            if(origin != null)
                request.Headers.Add("Origin", origin);
            return request;
        }

        /// <summary>Signs in and returns the <c>name=value</c> pair the browser would send back.</summary>
        private static async Task<string> SignInAsync(HttpClient client) {
            var response = await client.PostAsync("/login", null);
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            return Assert.Single(response.Headers.GetValues("Set-Cookie")).Split(';')[0];
        }

        private static async Task<WebApplication> StartAsync(Action<CookieSessionOptions> configure = null) {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
            builder.Services.Configure<CookieSessionOptions>(options => configure?.Invoke(options));
            builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
                .AddCookie(options => {
                    options.Cookie.Name = CookieName;
                    options.Cookie.Path = "/";
                    options.Cookie.HttpOnly = true;
                    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                    options.Cookie.SameSite = SameSiteMode.Lax;
                    options.Events.OnRedirectToLogin = context => {
                        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                        return Task.CompletedTask;
                    };
                    options.Events.OnRedirectToAccessDenied = context => {
                        context.Response.StatusCode = StatusCodes.Status403Forbidden;
                        return Task.CompletedTask;
                    };
                });
            builder.Services.AddAuthorization();
            builder.Services.AddCors(cors => cors.AddPolicy("spa", policy =>
                policy.WithOrigins(EvilOrigin).AllowCredentials().AllowAnyHeader().AllowAnyMethod()));

            var app = builder.Build();
            app.UseCors("spa");
            app.UseAuthentication();
            app.UseAuthorization();

            app.MapPost("/login", async (HttpContext context) => {
                var identity = new ClaimsIdentity([new Claim(ClaimTypes.Name, "alice")], CookieAuthenticationDefaults.AuthenticationScheme);
                await context.SignInAsync(new ClaimsPrincipal(identity));
                return Results.NoContent();
            });
            app.MapPost("/change", () => Results.NoContent()).RequireAuthorization().RequireTrustedOrigin();
            app.MapGet("/read", () => Results.Ok("data")).RequireAuthorization().RequireTrustedOrigin();
            app.MapGroup("/group").RequireAuthorization().RequireTrustedOrigin().MapPost("/change", () => Results.NoContent());

            await app.StartAsync();
            return app;
        }
    }
}
