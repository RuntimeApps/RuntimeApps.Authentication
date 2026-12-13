using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;

namespace RuntimeApps.Authentication.Test {
    public class AuthenticationEventOptionsTest {
        [Fact]
        public void Defaults_AreValid_AndKeepTheClientAddressOut() {
            var options = new AuthenticationEventOptions();

            options.Validate();

            Assert.Equal(TimeSpan.FromSeconds(2), options.SinkTimeout);
            Assert.False(options.IncludeClientAddress);
        }

        [Theory]
        [InlineData("00:00:00")]
        [InlineData("-00:00:01")]
        [InlineData("00:01:01")]
        public void ALimitOutsideTheAllowedRange_IsRejectedWithTheSettingInTheMessage(string timeout) {
            var options = new AuthenticationEventOptions { SinkTimeout = TimeSpan.Parse(timeout) };

            var failure = Assert.Throws<InvalidOperationException>(options.Validate);

            Assert.Contains(nameof(AuthenticationEventOptions.SinkTimeout), failure.Message);
        }

        [Theory]
        [InlineData("00:00:00.001")]
        [InlineData("00:01:00")]
        public void TheEdgesOfTheAllowedRange_AreAccepted(string timeout) {
            new AuthenticationEventOptions { SinkTimeout = TimeSpan.Parse(timeout) }.Validate();
        }
    }
}
