using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.Security;
using System.Net;
using System.Security.Claims;
using System.Text.Json;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// The README documents ASP.NET Core antiforgery as an optional second layer on top of <c>RequireTrustedOrigin()</c>. The
    /// library ships no code for it; this test proves the documented pattern works with a cookie session: a token endpoint, an
    /// endpoint filter, tokens bound to the signed-in user, and both layers enforced together.
    /// </summary>
    public sealed class AntiforgeryAddOnTest {
        private const string HeaderName = "X-CSRF-TOKEN";
        private const string OwnOrigin = "http://localhost";

        [Fact]
        public async Task PostWithAValidToken_FromAnAllowedOrigin_Succeeds() {
            await using var app = await StartAsync();
            var client = app.GetTestClient();
            var session = await SignInAsync(client, "alice");
            var (token, cookies) = await GetTokenAsync(client, session);

            var response = await client.SendAsync(Post("/change", cookies, OwnOrigin, token), TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        }

        [Fact]
        public async Task PostWithoutAToken_IsRejected_EvenFromAnAllowedOrigin() {
            await using var app = await StartAsync();
            var client = app.GetTestClient();
            var session = await SignInAsync(client, "alice");
            var (_, cookies) = await GetTokenAsync(client, session);

            var response = await client.SendAsync(Post("/change", cookies, OwnOrigin, null), TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            using var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
            Assert.Equal("invalid_antiforgery_token", problem.RootElement.GetProperty("code").GetString());
        }

        [Fact]
        public async Task PostWithAValidToken_FromAnUntrustedOrigin_IsStillRejectedByTheOriginCheck() {
            await using var app = await StartAsync();
            var client = app.GetTestClient();
            var session = await SignInAsync(client, "alice");
            var (token, cookies) = await GetTokenAsync(client, session);

            var response = await client.SendAsync(Post("/change", cookies, "https://evil.example", token), TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        }

        [Fact]
        public async Task ATokenIssuedToOneUser_IsNotAcceptedForAnotherUsersSession() {
            await using var app = await StartAsync();
            var client = app.GetTestClient();
            var aliceSession = await SignInAsync(client, "alice");
            var (aliceToken, aliceCookies) = await GetTokenAsync(client, aliceSession);
            var bobSession = await SignInAsync(client, "bob");

            // Bob's session cookie combined with Alice's antiforgery cookie and token.
            var antiforgeryCookie = aliceCookies.Split("; ").Single(c => c.StartsWith(".AspNetCore.Antiforgery", StringComparison.Ordinal));
            var response = await client.SendAsync(Post("/change", bobSession + "; " + antiforgeryCookie, OwnOrigin, aliceToken), TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }

        private static HttpRequestMessage Post(string path,
                                               string cookies,
                                               string origin,
                                               string token) {
            var request = new HttpRequestMessage(HttpMethod.Post, path);
            request.Headers.Add("Cookie", cookies);
            request.Headers.Add("Origin", origin);
            if(token != null)
                request.Headers.Add(HeaderName, token);
            return request;
        }

        private static async Task<string> SignInAsync(HttpClient client, string user) {
            var response = await client.PostAsync("/login?user=" + user, null);
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            return Assert.Single(response.Headers.GetValues("Set-Cookie")).Split(';')[0];
        }

        /// <summary>Calls the token endpoint with the session cookie; returns the request token and every cookie to send back.</summary>
        private static async Task<(string Token, string Cookies)> GetTokenAsync(HttpClient client, string session) {
            var request = new HttpRequestMessage(HttpMethod.Get, "/csrf");
            request.Headers.Add("Cookie", session);
            var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
            var token = body.RootElement.GetProperty("token").GetString();
            var cookies = string.Join("; ", new[] { session }.Concat(response.Headers.GetValues("Set-Cookie").Select(c => c.Split(';')[0])));
            return (token, cookies);
        }

        private static async Task<WebApplication> StartAsync() {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
            builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
                .AddCookie(options => {
                    options.Cookie.Name = "__Host-test-session";
                    options.Cookie.Path = "/";
                    options.Cookie.HttpOnly = true;
                    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                    options.Cookie.SameSite = SameSiteMode.Lax;
                    options.Events.OnRedirectToLogin = context => {
                        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                        return Task.CompletedTask;
                    };
                });
            builder.Services.AddAuthorization();
            builder.Services.AddAntiforgery(options => options.HeaderName = HeaderName);

            var app = builder.Build();
            app.UseAuthentication();
            app.UseAuthorization();

            app.MapPost("/login", async (HttpContext context, string user) => {
                var identity = new ClaimsIdentity([new Claim(ClaimTypes.Name, user)], CookieAuthenticationDefaults.AuthenticationScheme);
                await context.SignInAsync(new ClaimsPrincipal(identity));
                return Results.NoContent();
            });
            // The token is issued for the signed-in user, so only an authenticated caller can obtain a matching one.
            app.MapGet("/csrf", (HttpContext context, IAntiforgery antiforgery) =>
                Results.Ok(new { token = antiforgery.GetAndStoreTokens(context).RequestToken })).RequireAuthorization();
            app.MapPost("/change", () => Results.NoContent())
                .RequireAuthorization()
                .RequireTrustedOrigin()
                .RequireAntiforgeryToken();

            await app.StartAsync();
            return app;
        }
    }

    /// <summary>The endpoint filter shown in the README. Applications copy it; the library does not provide it.</summary>
    internal static class AntiforgeryEndpointExtensions {
        public static TBuilder RequireAntiforgeryToken<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder =>
            builder.AddEndpointFilter(async (context, next) => {
                var http = context.HttpContext;
                if(HttpMethods.IsGet(http.Request.Method) || HttpMethods.IsHead(http.Request.Method) ||
                    HttpMethods.IsOptions(http.Request.Method) || HttpMethods.IsTrace(http.Request.Method))
                    return await next(context);

                var antiforgery = http.RequestServices.GetRequiredService<IAntiforgery>();
                if(!await antiforgery.IsRequestValidAsync(http)) {
                    return TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: "Bad Request",
                        detail: "The antiforgery token is missing or invalid.",
                        extensions: new Dictionary<string, object> { ["code"] = "invalid_antiforgery_token" });
                }

                return await next(context);
            });
    }
}
