using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using RuntimeApps.Authentication.Shared.Extensions;
using System.Text;
using System.Text.Json.Nodes;

namespace RuntimeApps.Authentication.Test {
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
    }
}
