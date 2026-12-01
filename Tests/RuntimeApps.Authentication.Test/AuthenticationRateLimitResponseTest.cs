using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using RuntimeApps.Authentication.Endpoints.RateLimiting;
using RuntimeApps.Authentication.Features.RateLimiting.Contracts;
using RuntimeApps.Authentication.Features.RateLimiting.Models;
using RuntimeApps.Authentication.Features.RateLimiting.Services;
using RuntimeApps.Authentication.Shared.Extensions;

namespace RuntimeApps.Authentication.Test;

public class AuthenticationRateLimitResponseTest {
    private static async Task<(DefaultHttpContext Context, string Body)> Execute(IResult result) {
        var context = new DefaultHttpContext {
            RequestServices = new ServiceCollection().AddLogging().AddProblemDetails().BuildServiceProvider()
        };
        await using var body = new MemoryStream();
        context.Response.Body = body;

        await result.ExecuteAsync(context);

        body.Position = 0;
        return (context, await new StreamReader(body, Encoding.UTF8).ReadToEndAsync());
    }

    [Fact]
    public async Task TooManyRequests_Is429WithAStableProblemBody() {
        var (context, body) = await Execute(PublicErrorFactory.CreateTooManyRequests(TimeSpan.FromSeconds(12)));

        Assert.Equal(StatusCodes.Status429TooManyRequests, context.Response.StatusCode);
        Assert.Contains("problem+json", context.Response.ContentType);
        var json = JsonNode.Parse(body);
        Assert.Equal(429, (int)json["status"]);
        Assert.Equal("too_many_requests", (string)json["code"]);
        Assert.Equal("Too many requests. Try again later.", (string)json["detail"]);
    }

    [Theory]
    [InlineData(12, "12")]
    [InlineData(7.2, "8")]
    [InlineData(0.2, "1")]
    [InlineData(0, "1")]
    [InlineData(-5, "1")]
    public async Task TooManyRequests_SendsRetryAfterInWholeSecondsRoundedUp(double seconds, string expected) {
        var (context, _) = await Execute(PublicErrorFactory.CreateTooManyRequests(TimeSpan.FromSeconds(seconds)));

        Assert.Equal(expected, context.Response.Headers.RetryAfter.ToString());
    }

    [Fact]
    public async Task TooManyRequests_WithoutAKnownDelay_SendsNoRetryAfter() {
        var (context, _) = await Execute(PublicErrorFactory.CreateTooManyRequests());

        Assert.Equal(StatusCodes.Status429TooManyRequests, context.Response.StatusCode);
        Assert.False(context.Response.Headers.ContainsKey("Retry-After"));
    }

    [Fact]
    public async Task CheckRateLimit_WithoutALimiter_LetsTheRequestThrough() {
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() };

        Assert.Null(await context.CheckRateLimitAsync(AuthenticationRateLimitPolicies.Login, "alice"));
    }

    [Fact]
    public async Task CheckRateLimit_PassesPolicyAddressSubjectAndCancellationToTheLimiter() {
        var limiter = new Mock<IAuthenticationRateLimiter>();
        AuthenticationRateLimitRequest seen = default;
        CancellationToken seenToken = default;
        limiter.Setup(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()))
            .Callback<AuthenticationRateLimitRequest, CancellationToken>((request, token) => { seen = request; seenToken = token; })
            .Returns(new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Allowed));
        using var aborted = new CancellationTokenSource();
        var context = new DefaultHttpContext {
            RequestServices = new ServiceCollection().AddSingleton(limiter.Object).BuildServiceProvider(),
            RequestAborted = aborted.Token
        };
        context.Connection.RemoteIpAddress = IPAddress.Parse("10.1.2.3");

        var result = await context.CheckRateLimitAsync(AuthenticationRateLimitPolicies.Login, "alice");

        Assert.Null(result);
        Assert.Equal(AuthenticationRateLimitPolicies.Login, seen.Policy);
        Assert.Equal(IPAddress.Parse("10.1.2.3"), seen.ClientAddress);
        Assert.Equal("alice", seen.Subject);
        Assert.Equal(aborted.Token, seenToken);
    }

    [Fact]
    public async Task CheckRateLimit_WhenRejected_ReturnsTheTooManyRequestsResponse() {
        var limiter = new Mock<IAuthenticationRateLimiter>();
        limiter.Setup(l => l.AcquireAsync(It.IsAny<AuthenticationRateLimitRequest>(), It.IsAny<CancellationToken>()))
            .Returns(new ValueTask<AuthenticationRateLimitResult>(AuthenticationRateLimitResult.Rejected(TimeSpan.FromSeconds(30))));
        var context = new DefaultHttpContext {
            RequestServices = new ServiceCollection().AddSingleton(limiter.Object).BuildServiceProvider()
        };

        var result = await context.CheckRateLimitAsync(AuthenticationRateLimitPolicies.Register);

        Assert.NotNull(result);
        var (response, body) = await Execute(result);
        Assert.Equal(StatusCodes.Status429TooManyRequests, response.Response.StatusCode);
        Assert.Equal("30", response.Response.Headers.RetryAfter.ToString());
        Assert.Contains("too_many_requests", body);
    }

    [Fact]
    public async Task CheckRateLimit_WithTheInProcessLimiter_RejectsOnceTheLimitIsReached() {
        var services = new ServiceCollection();
        var options = new AuthenticationRateLimitOptions();
        options.Policies[AuthenticationRateLimitPolicies.Register].ClientPermitLimit = 1;
        services.AddSingleton<IAuthenticationRateLimiter>(new InProcessAuthenticationRateLimiter(Microsoft.Extensions.Options.Options.Create(options)));
        await using var provider = services.BuildServiceProvider();
        HttpContext Request() {
            var context = new DefaultHttpContext { RequestServices = provider };
            context.Connection.RemoteIpAddress = IPAddress.Parse("10.0.0.9");
            return context;
        }

        Assert.Null(await Request().CheckRateLimitAsync(AuthenticationRateLimitPolicies.Register));
        Assert.NotNull(await Request().CheckRateLimitAsync(AuthenticationRateLimitPolicies.Register));
    }

    [Fact]
    public async Task WithAuthenticationRateLimit_TagsTheEndpointOnlyWhenTheApplicationOptedIn() {
        await using var optedIn = CreateApp(withMarker: true);
        await using var optedOut = CreateApp(withMarker: false);

        optedIn.MapPost("/login", () => "ok").WithAuthenticationRateLimit(optedIn, AuthenticationRateLimitPolicies.Login);
        optedOut.MapPost("/login", () => "ok").WithAuthenticationRateLimit(optedOut, AuthenticationRateLimitPolicies.Login);

        Assert.Equal(AuthenticationRateLimitPolicies.Login, Single(optedIn).Metadata.GetMetadata<EnableRateLimitingAttribute>()?.PolicyName);
        Assert.Null(Single(optedOut).Metadata.GetMetadata<EnableRateLimitingAttribute>());
    }

    private static WebApplication CreateApp(bool withMarker) {
        var builder = WebApplication.CreateBuilder();
        if(withMarker)
            builder.Services.AddSingleton<AspNetCoreRateLimitingMarker>();
        return builder.Build();
    }

    private static Endpoint Single(WebApplication app) =>
        // Read the route builder's own data sources: the app's composite EndpointDataSource is only filled in once the
        // pipeline is built, which never happens here.
        Assert.Single(((IEndpointRouteBuilder)app).DataSources.SelectMany(source => source.Endpoints));
}
