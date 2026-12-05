using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Moq;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.Endpoints.RefreshTokens;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.AccountStatus.Contracts;
using RuntimeApps.Authentication.Features.AccountStatus.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.RefreshTokens.Contracts;
using RuntimeApps.Authentication.Features.RefreshTokens.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;

namespace RuntimeApps.Authentication.Test;

public sealed class RefreshTokenEndpointModeTest {
    private const string JwtDefaultScheme = "default-cookie";
    private const string CookieDefaultScheme = "default-jwt";
    private const string CookieSessionScheme = "app-cookie";
    private const string OldRefreshToken = "old-refresh-token";
    private const string NewRefreshToken = "new-refresh-token";

    [Fact]
    public async Task JwtRefresh_UsesBodyAndReturnsJwt_EvenWhenDefaultSignInIsCookie() {
        var user = NewUser();
        var refresh = NewRefreshService(user);
        var jwt = new Mock<IJwtProvider<IdentityUser>>();
        jwt.Setup(provider => provider.GenerateTokenAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new Token { AuthenticationToken = "access-token" });
        using var app = CreateApp(AuthenticationSessionMode.Jwt, refresh.Object, jwt.Object);
        var context = NewRequest(app, "refresh", OldRefreshToken, asJson: true);

        await InvokeAsync(app, "refresh", context);

        Assert.Equal(StatusCodes.Status200OK, context.Response.StatusCode);
        Assert.False(context.Response.Headers.ContainsKey("Set-Cookie"));
        context.Response.Body.Position = 0;
        var response = await JsonSerializer.DeserializeAsync<Token>(context.Response.Body, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.Equal("access-token", response?.AuthenticationToken);
        Assert.Equal(NewRefreshToken, response?.RefreshToken);
        refresh.Verify(service => service.RotateAsync(OldRefreshToken, It.IsAny<CancellationToken>()), Times.Once);
        jwt.Verify(provider => provider.GenerateTokenAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task CookieRefresh_UsesConfiguredCookieScheme_EvenWhenDefaultSignInIsJwt() {
        var user = NewUser();
        var refresh = NewRefreshService(user);
        using var app = CreateApp(AuthenticationSessionMode.Cookie, refresh.Object);
        var context = NewRequest(app, "refresh", OldRefreshToken, asJson: false);

        await InvokeAsync(app, "refresh", context);

        Assert.Equal(StatusCodes.Status204NoContent, context.Response.StatusCode);
        var setCookie = context.Response.Headers.SetCookie.ToString();
        Assert.Contains("app-cookie=", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("__Host-runtimeapps-refresh=" + NewRefreshToken, setCookie, StringComparison.Ordinal);
        Assert.DoesNotContain("default-cookie=", setCookie, StringComparison.OrdinalIgnoreCase);
        refresh.Verify(service => service.RotateAsync(OldRefreshToken, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task JwtLogout_RevokesBodyCredentialWithoutCookieOperations() {
        var refresh = NewRefreshService(NewUser());
        refresh.Setup(service => service.RevokeAsync(OldRefreshToken, It.IsAny<CancellationToken>())).ReturnsAsync(true);
        using var app = CreateApp(AuthenticationSessionMode.Jwt, refresh.Object);
        var context = NewRequest(app, "logout", OldRefreshToken, asJson: true);

        await InvokeAsync(app, "logout", context);

        Assert.Equal(StatusCodes.Status204NoContent, context.Response.StatusCode);
        Assert.False(context.Response.Headers.ContainsKey("Set-Cookie"));
        refresh.Verify(service => service.RevokeAsync(OldRefreshToken, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task CookieLogout_RevokesCookieAndSignsOutConfiguredScheme() {
        var refresh = NewRefreshService(NewUser());
        refresh.Setup(service => service.RevokeAsync(OldRefreshToken, It.IsAny<CancellationToken>())).ReturnsAsync(true);
        using var app = CreateApp(AuthenticationSessionMode.Cookie, refresh.Object);
        var context = NewRequest(app, "logout", OldRefreshToken, asJson: false);

        await InvokeAsync(app, "logout", context);

        Assert.Equal(StatusCodes.Status204NoContent, context.Response.StatusCode);
        var setCookie = context.Response.Headers.SetCookie.ToString();
        Assert.Contains("app-cookie=", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("__Host-runtimeapps-refresh=", setCookie, StringComparison.Ordinal);
        Assert.DoesNotContain("default-cookie=", setCookie, StringComparison.OrdinalIgnoreCase);
        refresh.Verify(service => service.RevokeAsync(OldRefreshToken, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task JwtLogoutAll_RevokesAllWithoutCookieOperations() {
        var user = NewUser();
        var refresh = NewRefreshService(user);
        refresh.Setup(service => service.RevokeAllAsync(user.Id, It.IsAny<CancellationToken>())).ReturnsAsync(2);
        using var app = CreateApp(AuthenticationSessionMode.Jwt, refresh.Object);
        var context = NewRequest(app, "logout/all", null, asJson: false);
        context.User = PrincipalFor(user);

        await InvokeAsync(app, "logout/all", context);

        Assert.Equal(StatusCodes.Status204NoContent, context.Response.StatusCode);
        Assert.False(context.Response.Headers.ContainsKey("Set-Cookie"));
        refresh.Verify(service => service.RevokeAllAsync(user.Id, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task CookieLogoutAll_RevokesAllAndSignsOutConfiguredScheme() {
        var user = NewUser();
        var refresh = NewRefreshService(user);
        refresh.Setup(service => service.RevokeAllAsync(user.Id, It.IsAny<CancellationToken>())).ReturnsAsync(2);
        using var app = CreateApp(AuthenticationSessionMode.Cookie, refresh.Object);
        var context = NewRequest(app, "logout/all", null, asJson: false);
        context.User = PrincipalFor(user);

        await InvokeAsync(app, "logout/all", context);

        Assert.Equal(StatusCodes.Status204NoContent, context.Response.StatusCode);
        var setCookie = context.Response.Headers.SetCookie.ToString();
        Assert.Contains("app-cookie=", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("__Host-runtimeapps-refresh=", setCookie, StringComparison.Ordinal);
        Assert.DoesNotContain("default-cookie=", setCookie, StringComparison.OrdinalIgnoreCase);
        refresh.Verify(service => service.RevokeAllAsync(user.Id, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Refresh_WhenTheLimiterRejects_Answers429WithRetryAfter_AndDoesNotRotateTheToken() {
        var refresh = NewRefreshService(NewUser());
        var limiter = new Mock<IAuthenticationRateLimiter>();
        limiter.Setup(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()))
            .Returns(new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Rejected(TimeSpan.FromSeconds(20))));
        using var app = CreateApp(AuthenticationSessionMode.Jwt, refresh.Object, limiter: limiter.Object);
        var context = NewRequest(app, "refresh", OldRefreshToken, asJson: true);
        context.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("10.4.5.6");

        await InvokeAsync(app, "refresh", context);

        Assert.Equal(StatusCodes.Status429TooManyRequests, context.Response.StatusCode);
        Assert.Equal("20", context.Response.Headers.RetryAfter.ToString());
        refresh.Verify(service => service.RotateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        limiter.Verify(l => l.AcquireAsync(
            It.Is<AuthenticationRateLimitRequest>(r => r.Policy == AuthenticationRateLimitPolicies.Refresh && r.Subject == null &&
                Equals(r.ClientAddress, System.Net.IPAddress.Parse("10.4.5.6"))),
            It.IsAny<CancellationToken>()), Times.Once);
    }

    private static Mock<IAccountStatusPolicy<IdentityUser>> PolicyReturning(AccountStatusResult result) {
        var policy = new Mock<IAccountStatusPolicy<IdentityUser>>();
        policy.Setup(p => p.EvaluateAsync(It.IsAny<IdentityUser>(), It.IsAny<AccountStatusPurpose>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(result);
        return policy;
    }

    [Theory]
    [InlineData(AccountStatusOutcome.Temporary)]
    [InlineData(AccountStatusOutcome.Permanent)]
    public async Task JwtRefresh_WhenThePolicyDeniesTheAccount_Answers401WithoutATokenAndRevokesTheSession(AccountStatusOutcome outcome) {
        var user = NewUser();
        var refresh = NewRefreshService(user);
        var jwt = new Mock<IJwtProvider<IdentityUser>>();
        var policy = PolicyReturning(new AccountStatusResult(outcome, "internal-reason"));
        using var app = CreateApp(AuthenticationSessionMode.Jwt, refresh.Object, jwt.Object, accountStatusPolicy: policy.Object);
        var context = NewRequest(app, "refresh", OldRefreshToken, asJson: true);

        await InvokeAsync(app, "refresh", context);

        Assert.Equal(StatusCodes.Status401Unauthorized, context.Response.StatusCode);
        Assert.Equal(0, context.Response.Body.Length);
        Assert.False(context.Response.Headers.ContainsKey("Set-Cookie"));
        policy.Verify(p => p.EvaluateAsync(It.Is<IdentityUser>(u => u.Id == user.Id), AccountStatusPurpose.Refresh, It.IsAny<CancellationToken>()), Times.Once);
        refresh.Verify(service => service.RevokeAsync(NewRefreshToken, It.IsAny<CancellationToken>()), Times.Once);
        jwt.Verify(provider => provider.GenerateTokenAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task CookieRefresh_WhenThePolicyDeniesTheAccount_Answers401AndSetsNoCookie() {
        var refresh = NewRefreshService(NewUser());
        var policy = PolicyReturning(AccountStatusResult.Permanent("internal-reason"));
        using var app = CreateApp(AuthenticationSessionMode.Cookie, refresh.Object, accountStatusPolicy: policy.Object);
        var context = NewRequest(app, "refresh", OldRefreshToken, asJson: false);

        await InvokeAsync(app, "refresh", context);

        Assert.Equal(StatusCodes.Status401Unauthorized, context.Response.StatusCode);
        Assert.False(context.Response.Headers.ContainsKey("Set-Cookie"));
        refresh.Verify(service => service.RevokeAsync(NewRefreshToken, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Refresh_WhenThePolicyAllowsTheAccount_IssuesTheSession() {
        var user = NewUser();
        var refresh = NewRefreshService(user);
        var jwt = new Mock<IJwtProvider<IdentityUser>>();
        jwt.Setup(provider => provider.GenerateTokenAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new Token { AuthenticationToken = "access-token" });
        var policy = PolicyReturning(AccountStatusResult.Allowed);
        using var app = CreateApp(AuthenticationSessionMode.Jwt, refresh.Object, jwt.Object, accountStatusPolicy: policy.Object);
        var context = NewRequest(app, "refresh", OldRefreshToken, asJson: true);

        await InvokeAsync(app, "refresh", context);

        Assert.Equal(StatusCodes.Status200OK, context.Response.StatusCode);
        refresh.Verify(service => service.RevokeAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    private const string EvilOrigin = "https://evil.example";
    private const string TrustedOrigin = "https://app.example.test";

    private static async Task<string> ProblemCodeOf(HttpContext context) {
        context.Response.Body.Position = 0;
        using var problem = await JsonDocument.ParseAsync(context.Response.Body);
        return problem.RootElement.GetProperty("code").GetString();
    }

    [Fact]
    public async Task CookieRefresh_FromAnUntrustedOrigin_Answers403Problem_AndDoesNotRotateTheToken() {
        var refresh = NewRefreshService(NewUser());
        using var app = CreateApp(AuthenticationSessionMode.Cookie, refresh.Object);
        var context = NewRequest(app, "refresh", OldRefreshToken, asJson: false);
        context.Request.Headers.Origin = EvilOrigin;

        await InvokeAsync(app, "refresh", context);

        Assert.Equal(StatusCodes.Status403Forbidden, context.Response.StatusCode);
        Assert.False(context.Response.Headers.ContainsKey("Set-Cookie"));
        Assert.Equal("forbidden_origin", await ProblemCodeOf(context));
        refresh.Verify(service => service.RotateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task CookieRefresh_WithoutAnOriginHeader_Answers403_AndDoesNotRotateTheToken() {
        var refresh = NewRefreshService(NewUser());
        using var app = CreateApp(AuthenticationSessionMode.Cookie, refresh.Object);
        var context = NewRequest(app, "refresh", OldRefreshToken, asJson: false);
        context.Request.Headers.Remove("Origin");

        await InvokeAsync(app, "refresh", context);

        Assert.Equal(StatusCodes.Status403Forbidden, context.Response.StatusCode);
        refresh.Verify(service => service.RotateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task CookieRefresh_WithTwoOriginHeaders_Answers403() {
        var refresh = NewRefreshService(NewUser());
        using var app = CreateApp(AuthenticationSessionMode.Cookie, refresh.Object);
        var context = NewRequest(app, "refresh", OldRefreshToken, asJson: false);
        context.Request.Headers.Origin = new Microsoft.Extensions.Primitives.StringValues(new[] { "https://api.example.test", "https://api.example.test" });

        await InvokeAsync(app, "refresh", context);

        Assert.Equal(StatusCodes.Status403Forbidden, context.Response.StatusCode);
        refresh.Verify(service => service.RotateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Theory]
    [InlineData(TrustedOrigin)]
    [InlineData("https://APP.example.test")]
    [InlineData("https://app.example.test:443")]
    public async Task CookieRefresh_FromAConfiguredTrustedOrigin_IsAllowed(string origin) {
        var refresh = NewRefreshService(NewUser());
        using var app = CreateApp(AuthenticationSessionMode.Cookie, refresh.Object,
            configureCookie: options => options.TrustedOrigins.Add(TrustedOrigin));
        var context = NewRequest(app, "refresh", OldRefreshToken, asJson: false);
        context.Request.Headers.Origin = origin;

        await InvokeAsync(app, "refresh", context);

        Assert.Equal(StatusCodes.Status204NoContent, context.Response.StatusCode);
    }

    [Fact]
    public async Task CookieRefresh_TrustedOriginWrittenWithItsDefaultPort_MatchesTheBrowsersOrigin() {
        var refresh = NewRefreshService(NewUser());
        using var app = CreateApp(AuthenticationSessionMode.Cookie, refresh.Object,
            configureCookie: options => options.TrustedOrigins.Add("https://app.example.test:443"));
        var context = NewRequest(app, "refresh", OldRefreshToken, asJson: false);
        context.Request.Headers.Origin = TrustedOrigin;

        await InvokeAsync(app, "refresh", context);

        Assert.Equal(StatusCodes.Status204NoContent, context.Response.StatusCode);
    }

    [Theory]
    [InlineData("http://app.example.test")]
    [InlineData("https://app.example.test.evil.example")]
    [InlineData("https://sub.app.example.test")]
    [InlineData("https://app.example.test:8443")]
    [InlineData("https://app.example.test/path")]
    [InlineData("null")]
    public async Task CookieRefresh_OnlyTheExactTrustedOriginIsAllowed(string origin) {
        var refresh = NewRefreshService(NewUser());
        using var app = CreateApp(AuthenticationSessionMode.Cookie, refresh.Object,
            configureCookie: options => options.TrustedOrigins.Add(TrustedOrigin));
        var context = NewRequest(app, "refresh", OldRefreshToken, asJson: false);
        context.Request.Headers.Origin = origin;

        await InvokeAsync(app, "refresh", context);

        Assert.Equal(StatusCodes.Status403Forbidden, context.Response.StatusCode);
        refresh.Verify(service => service.RotateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task CookieLogout_FromAnUntrustedOrigin_Answers403_AndRevokesNothing() {
        var refresh = NewRefreshService(NewUser());
        using var app = CreateApp(AuthenticationSessionMode.Cookie, refresh.Object);
        var context = NewRequest(app, "logout", OldRefreshToken, asJson: false);
        context.Request.Headers.Origin = EvilOrigin;

        await InvokeAsync(app, "logout", context);

        Assert.Equal(StatusCodes.Status403Forbidden, context.Response.StatusCode);
        Assert.False(context.Response.Headers.ContainsKey("Set-Cookie"));
        Assert.Equal("forbidden_origin", await ProblemCodeOf(context));
        refresh.Verify(service => service.RevokeAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task CookieLogoutAll_FromAnUntrustedOrigin_Answers403_AndRevokesNothing() {
        var user = NewUser();
        var refresh = NewRefreshService(user);
        using var app = CreateApp(AuthenticationSessionMode.Cookie, refresh.Object);
        var context = NewRequest(app, "logout/all", null, asJson: false);
        context.User = PrincipalFor(user);
        context.Request.Headers.Origin = EvilOrigin;

        await InvokeAsync(app, "logout/all", context);

        Assert.Equal(StatusCodes.Status403Forbidden, context.Response.StatusCode);
        Assert.False(context.Response.Headers.ContainsKey("Set-Cookie"));
        refresh.Verify(service => service.RevokeAllAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task CookieRefresh_FromAnUntrustedOrigin_IsRejectedBeforeTheLimiterCountsIt() {
        var refresh = NewRefreshService(NewUser());
        var limiter = new Mock<IAuthenticationRateLimiter>();
        using var app = CreateApp(AuthenticationSessionMode.Cookie, refresh.Object, limiter: limiter.Object);
        var context = NewRequest(app, "refresh", OldRefreshToken, asJson: false);
        context.Request.Headers.Origin = EvilOrigin;

        await InvokeAsync(app, "refresh", context);

        Assert.Equal(StatusCodes.Status403Forbidden, context.Response.StatusCode);
        limiter.Verify(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task JwtRefresh_IgnoresTheOriginHeader() {
        var user = NewUser();
        var refresh = NewRefreshService(user);
        var jwt = new Mock<IJwtProvider<IdentityUser>>();
        jwt.Setup(provider => provider.GenerateTokenAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new Token { AuthenticationToken = "access-token" });
        using var app = CreateApp(AuthenticationSessionMode.Jwt, refresh.Object, jwt.Object);
        var context = NewRequest(app, "refresh", OldRefreshToken, asJson: true);
        context.Request.Headers.Origin = EvilOrigin;

        await InvokeAsync(app, "refresh", context);

        Assert.Equal(StatusCodes.Status200OK, context.Response.StatusCode);
    }

    [Fact]
    public void AddRefreshToken_DoesNotRegisterALimiter_SoThrottlingStaysOptIn() {
        using var app = CreateApp(AuthenticationSessionMode.Jwt, NewRefreshService(NewUser()).Object);

        Assert.Null(app.Services.GetService<IAuthenticationRateLimiter>());
    }

    private static EndpointHost CreateApp(
        AuthenticationSessionMode mode,
        IRefreshTokenService<string> refreshService,
        IJwtProvider<IdentityUser> jwtProvider = null,
        IAuthenticationRateLimiter limiter = null,
        Action<CookieSessionOptions> configureCookie = null,
        IAccountStatusPolicy<IdentityUser> accountStatusPolicy = null) {
        var services = new ServiceCollection();
        var wrongDefault = mode == AuthenticationSessionMode.Jwt ? JwtDefaultScheme : CookieDefaultScheme;
        var authentication = services.AddAuthentication(options => {
            options.DefaultAuthenticateScheme = wrongDefault;
            options.DefaultChallengeScheme = wrongDefault;
            options.DefaultSignInScheme = wrongDefault;
        });
        authentication.AddCookie(JwtDefaultScheme, options => options.Cookie.Name = "default-cookie");
        authentication.AddJwtBearer(CookieDefaultScheme);
        authentication.AddCookie(CookieSessionScheme, options => {
            options.Cookie.Name = "app-cookie";
            // The session issuer requires a Secure session cookie, so the fixture must configure one.
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        });
        services.AddLogging();
        services.AddDataProtection().UseEphemeralDataProtectionProvider();

        var runtime = authentication.AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>();
        runtime.AddRefreshToken();
        if(mode == AuthenticationSessionMode.Jwt)
            runtime.UseJwt("jwt", options => {
                // These tests only select JWT session mode, but UseJwt requires a complete and secure setup.
                JwtTestHarness.ApplyBaseline(options);
                options.TokenValidationParameters.IssuerSigningKey = JwtTestHarness.HmacKey("test");
            });
        else
            runtime.AddCookieAuthenticationSessionIssuer(options => {
                options.Scheme = CookieSessionScheme;
                configureCookie?.Invoke(options);
            });

        var user = NewUser();
        var principal = PrincipalFor(user);
        var userManager = new Mock<IUserManager<IdentityUser>>();
        userManager.Setup(manager => manager.FindByIdAsync(user.Id)).ReturnsAsync(user);
        userManager.Setup(manager => manager.GetUserAsync(It.IsAny<ClaimsPrincipal>())).ReturnsAsync(user);
        var lockout = new Mock<IUserLockoutManager<IdentityUser>>();
        lockout.Setup(manager => manager.IsLockedOutAsync(user)).ReturnsAsync(false);
        var logins = new Mock<IUserLoginManager<IdentityUser>>();
        logins.Setup(manager => manager.GetLoginsAsync(user)).ReturnsAsync(new List<UserLoginInfo>());
        var signIn = new Mock<ISignInManager<IdentityUser>>();
        signIn.Setup(manager => manager.CanSignInAsync(user)).ReturnsAsync(true);
        var principalFactory = new Mock<IUserClaimsPrincipalFactory<IdentityUser>>();
        principalFactory.Setup(factory => factory.CreateAsync(user)).ReturnsAsync(principal);

        services.Replace(ServiceDescriptor.Singleton<IUserManager<IdentityUser>>(userManager.Object));
        services.Replace(ServiceDescriptor.Singleton<IUserLockoutManager<IdentityUser>>(lockout.Object));
        services.Replace(ServiceDescriptor.Singleton<IUserLoginManager<IdentityUser>>(logins.Object));
        services.Replace(ServiceDescriptor.Singleton<ISignInManager<IdentityUser>>(signIn.Object));
        services.Replace(ServiceDescriptor.Singleton<IUserClaimsPrincipalFactory<IdentityUser>>(principalFactory.Object));
        services.Replace(ServiceDescriptor.Singleton<IRefreshTokenService<string>>(refreshService));
        if(accountStatusPolicy != null)
            services.Replace(ServiceDescriptor.Singleton<IAccountStatusPolicy<IdentityUser>>(accountStatusPolicy));
        if(jwtProvider != null)
            services.Replace(ServiceDescriptor.Singleton<IJwtProvider<IdentityUser>>(jwtProvider));
        if(limiter != null)
            services.AddSingleton(limiter);

        var serviceProvider = services.BuildServiceProvider();
        var endpoints = new TestEndpointRouteBuilder(serviceProvider);
        endpoints.MapSessionApi<IdentityUser, string>();
        return new EndpointHost(serviceProvider, endpoints);
    }

    private static Mock<IRefreshTokenService<string>> NewRefreshService(IdentityUser user) {
        var refresh = new Mock<IRefreshTokenService<string>>();
        refresh.Setup(service => service.RotateAsync(OldRefreshToken, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new RefreshTokenSession<string> {
                UserId = user.Id,
                SessionId = Guid.NewGuid(),
                RefreshToken = NewRefreshToken,
                ExpiresAt = DateTimeOffset.UtcNow.AddDays(1)
            });
        return refresh;
    }

    private static IdentityUser NewUser() => new() { Id = "user-1", EmailConfirmed = true };

    private static ClaimsPrincipal PrincipalFor(IdentityUser user) => new(new ClaimsIdentity(
        new[] { new Claim(ClaimTypes.NameIdentifier, user.Id) }, "test"));

    private static DefaultHttpContext NewRequest(EndpointHost app, string path, string refreshToken, bool asJson) {
        var context = new DefaultHttpContext { RequestServices = app.Services };
        context.Request.Method = "POST";
        context.Request.Path = "/" + path;
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("api.example.test");
        context.Response.Body = new MemoryStream();
        if(refreshToken != null) {
            if(asJson) {
                context.Request.ContentType = "application/json";
                context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new RefreshTokenRequest { RefreshToken = refreshToken })));
            } else {
                context.Request.Headers.Cookie = "__Host-runtimeapps-refresh=" + refreshToken;
                context.Request.Headers.Origin = "https://api.example.test";
            }
        } else if(path == "logout/all") {
            context.Request.Headers.Origin = "https://api.example.test";
        }
        return context;
    }

    private static async Task InvokeAsync(EndpointHost app, string route, HttpContext context) {
        var endpoint = app.Endpoints.DataSources.SelectMany(source => source.Endpoints).OfType<RouteEndpoint>()
            .Single(candidate => string.Equals(candidate.RoutePattern.RawText?.Trim('/'), route, StringComparison.OrdinalIgnoreCase));
        context.SetEndpoint(endpoint);
        var requestDelegate = endpoint.RequestDelegate ?? throw new InvalidOperationException("Mapped endpoint has no request delegate.");
        await requestDelegate(context);
    }

    private sealed class EndpointHost : IDisposable {
        public EndpointHost(IServiceProvider services, TestEndpointRouteBuilder endpoints) {
            Services = services;
            Endpoints = endpoints;
        }

        public IServiceProvider Services { get; }
        public TestEndpointRouteBuilder Endpoints { get; }
        public void Dispose() => (Services as IDisposable)?.Dispose();
    }

    private sealed class TestEndpointRouteBuilder : IEndpointRouteBuilder {
        public TestEndpointRouteBuilder(IServiceProvider services) => ServiceProvider = services;

        public ICollection<EndpointDataSource> DataSources { get; } = new List<EndpointDataSource>();
        public IServiceProvider ServiceProvider { get; }
        public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
    }
}
