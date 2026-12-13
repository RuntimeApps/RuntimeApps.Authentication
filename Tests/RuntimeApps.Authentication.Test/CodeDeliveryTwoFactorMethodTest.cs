using Microsoft.AspNetCore.Identity;
using Moq;
using RuntimeApps.Authentication.Features.TwoFactor.Services;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Test {
    public class CodeDeliveryTwoFactorMethodTest {
        private const string Provider = "TestProvider";
        private const string GoodCode = "123456";

        public sealed class TestDeliveryMethod(IUserTwoFactorManager<IdentityUser<int>> twoFactor, IUserTokenManager<IdentityUser<int>> tokens): CodeDeliveryTwoFactorMethod<IdentityUser<int>>(twoFactor, tokens) {
            public bool DestinationConfirmed { get; set; } = true;
            public List<string> Delivered { get; } = [];
            public override string Name => "email";
            public override string TokenProvider => Provider;
            protected override Task<bool> IsDestinationConfirmedAsync(IdentityUser<int> user, CancellationToken cancellationToken) => Task.FromResult(DestinationConfirmed);
            protected override Task DeliverAsync(IdentityUser<int> user, string code, CancellationToken cancellationToken) {
                Delivered.Add(code);
                return Task.CompletedTask;
            }
        }

        private sealed class Fixture {
            public Mock<IUserTwoFactorManager<IdentityUser<int>>> TwoFactor { get; } = new();
            public Mock<IUserTokenManager<IdentityUser<int>>> Tokens { get; } = new();
            public Dictionary<string, string> Stored { get; } = [];
            public bool Enabled { get; set; } = true;
            public TestDeliveryMethod Method { get; }
            public IdentityUser<int> User { get; } = new() {
                Id = 7,
                UserName = "alice"
            };

            public Fixture() {
                TwoFactor.Setup(m => m.GetTwoFactorEnabledAsync(It.IsAny<IdentityUser<int>>())).ReturnsAsync(() => Enabled);
                TwoFactor.Setup(m => m.GenerateTwoFactorTokenAsync(It.IsAny<IdentityUser<int>>(), Provider)).ReturnsAsync(GoodCode);
                TwoFactor.Setup(m => m.VerifyTwoFactorTokenAsync(It.IsAny<IdentityUser<int>>(), Provider, It.IsAny<string>()))
                    .ReturnsAsync((IdentityUser<int> _, string _, string token) => token == GoodCode);
                Tokens.Setup(m => m.GetAuthenticationTokenAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<string>()))
                    .ReturnsAsync((IdentityUser<int> _, string p, string n) => Stored.GetValueOrDefault($"{p}/{n}"));
                Tokens.Setup(m => m.SetAuthenticationTokenAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>()))
                    .Callback((IdentityUser<int> _, string p, string n, string v) => Stored[$"{p}/{n}"] = v).ReturnsAsync(IdentityResult.Success);
                Tokens.Setup(m => m.RemoveAuthenticationTokenAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<string>()))
                    .Callback((IdentityUser<int> _, string p, string n) => Stored.Remove($"{p}/{n}")).ReturnsAsync(IdentityResult.Success);
                Method = new TestDeliveryMethod(TwoFactor.Object, Tokens.Object);
            }

            public Task EnrollAsync() => Method.ConfirmEnrollmentAsync(User, GoodCode, CancellationToken.None);
        }

        [Fact]
        public async Task IsEnrolled_NeedsTheFlag_TheMarker_AndAConfirmedDestination() {
            var f = new Fixture();
            await f.EnrollAsync();
            Assert.True(await f.Method.IsEnrolledAsync(f.User, TestContext.Current.CancellationToken));

            f.Enabled = false;
            Assert.False(await f.Method.IsEnrolledAsync(f.User, TestContext.Current.CancellationToken));
            f.Enabled = true;
            f.Method.DestinationConfirmed = false;
            Assert.False(await f.Method.IsEnrolledAsync(f.User, TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task IsEnrolled_ConfirmedEmailAloneDoesNotEnrollTheUser() {
            var f = new Fixture();

            Assert.True(f.Enabled);
            Assert.True(f.Method.DestinationConfirmed);
            Assert.False(await f.Method.IsEnrolledAsync(f.User, TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task CanEnroll_FollowsTheDestination() {
            var f = new Fixture();
            Assert.True(await f.Method.CanEnrollAsync(f.User, TestContext.Current.CancellationToken));
            f.Method.DestinationConfirmed = false;
            Assert.False(await f.Method.CanEnrollAsync(f.User, TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task BeginEnrollment_DeliversACode_ReturnsNoSecret_AndDoesNotEnroll() {
            var f = new Fixture();

            var info = await f.Method.BeginEnrollmentAsync(f.User, TestContext.Current.CancellationToken);

            Assert.Equal("email", info.Method);
            Assert.Empty(info.Properties);
            Assert.Equal([GoodCode], f.Method.Delivered);
            Assert.Empty(f.Stored);
            Assert.False(await f.Method.IsEnrolledAsync(f.User, TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task BeginEnrollment_WhenAlreadyEnrolled_OrWithoutDestination_ThrowsAndSendsNothing() {
            var f = new Fixture();
            f.Method.DestinationConfirmed = false;
            await Assert.ThrowsAsync<InvalidOperationException>(() => f.Method.BeginEnrollmentAsync(f.User, TestContext.Current.CancellationToken));

            f.Method.DestinationConfirmed = true;
            await f.EnrollAsync();
            await Assert.ThrowsAsync<InvalidOperationException>(() => f.Method.BeginEnrollmentAsync(f.User, TestContext.Current.CancellationToken));

            Assert.Empty(f.Method.Delivered);
        }

        [Fact]
        public async Task ConfirmEnrollment_WithTheRightCode_StoresTheMarker() {
            var f = new Fixture();

            Assert.True(await f.Method.ConfirmEnrollmentAsync(f.User, "123 456", TestContext.Current.CancellationToken));

            Assert.Single(f.Stored);
            Assert.Contains("email.enrolled", f.Stored.Keys.Single());
        }

        [Theory]
        [InlineData("654321")]
        [InlineData("12345")]
        [InlineData("12345a")]
        [InlineData("")]
        [InlineData(null)]
        public async Task ConfirmEnrollment_WithWrongOrMalformedCode_StoresNothing(string code) {
            var f = new Fixture();

            Assert.False(await f.Method.ConfirmEnrollmentAsync(f.User, code, TestContext.Current.CancellationToken));

            Assert.Empty(f.Stored);
        }

        [Fact]
        public async Task ConfirmEnrollment_WithoutADestination_IsRefused_AndTheCodeIsNotChecked() {
            var f = new Fixture();
            f.Method.DestinationConfirmed = false;

            Assert.False(await f.Method.ConfirmEnrollmentAsync(f.User, GoodCode, TestContext.Current.CancellationToken));

            f.TwoFactor.Verify(m => m.VerifyTwoFactorTokenAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<string>()), Times.Never);
        }

        [Fact]
        public async Task ConfirmEnrollment_WhenTheMarkerCannotBeSaved_Throws() {
            var f = new Fixture();
            f.Tokens.Setup(m => m.SetAuthenticationTokenAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>()))
                .ReturnsAsync(IdentityResult.Failed());

            await Assert.ThrowsAsync<InvalidOperationException>(() => f.Method.ConfirmEnrollmentAsync(f.User, GoodCode, TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task ClearEnrollment_RemovesTheMarker_AndIsIdempotent() {
            var f = new Fixture();
            await f.EnrollAsync();

            await f.Method.ClearEnrollmentAsync(f.User, TestContext.Current.CancellationToken);
            await f.Method.ClearEnrollmentAsync(f.User, TestContext.Current.CancellationToken);

            Assert.Empty(f.Stored);
            Assert.False(await f.Method.IsEnrolledAsync(f.User, TestContext.Current.CancellationToken));
            f.Tokens.Verify(m => m.RemoveAuthenticationTokenAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<string>()), Times.Once);
        }

        [Fact]
        public async Task SendChallenge_DeliversForAnEnrolledUser_AndRefusesOtherwise() {
            var f = new Fixture();
            await Assert.ThrowsAsync<InvalidOperationException>(() => f.Method.SendChallengeAsync(f.User, TestContext.Current.CancellationToken));
            Assert.Empty(f.Method.Delivered);

            await f.EnrollAsync();
            await f.Method.SendChallengeAsync(f.User, TestContext.Current.CancellationToken);

            Assert.Equal([GoodCode], f.Method.Delivered);
        }

        [Fact]
        public async Task SendChallenge_WhenCancelled_SendsNothing() {
            var f = new Fixture();
            await f.EnrollAsync();
            using var cts = new CancellationTokenSource();
            await cts.CancelAsync();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => f.Method.SendChallengeAsync(f.User, cts.Token));

            Assert.Empty(f.Method.Delivered);
        }

        [Fact]
        public async Task SendChallenge_WhenNoCodeIsGenerated_ThrowsAndDeliversNothing() {
            var f = new Fixture();
            await f.EnrollAsync();
            f.TwoFactor.Setup(m => m.GenerateTwoFactorTokenAsync(It.IsAny<IdentityUser<int>>(), Provider)).ReturnsAsync((string)null);

            await Assert.ThrowsAsync<InvalidOperationException>(() => f.Method.SendChallengeAsync(f.User, TestContext.Current.CancellationToken));

            Assert.Empty(f.Method.Delivered);
        }

        [Fact]
        public async Task Verify_ChecksTheProvider_OnlyForEnrolledUsers() {
            var f = new Fixture();
            Assert.False(await f.Method.VerifyAsync(f.User, GoodCode, TestContext.Current.CancellationToken));
            f.TwoFactor.Verify(m => m.VerifyTwoFactorTokenAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<string>(), It.IsAny<string>()), Times.Never);

            await f.EnrollAsync();
            Assert.True(await f.Method.VerifyAsync(f.User, "123-456", TestContext.Current.CancellationToken));
            Assert.False(await f.Method.VerifyAsync(f.User, "000000", TestContext.Current.CancellationToken));
        }

        [Theory]
        [InlineData("123456", "123456")]
        [InlineData(" 123 456 ", "123456")]
        [InlineData("123-456", "123456")]
        [InlineData("12345", null)]
        [InlineData("1234567", null)]
        [InlineData("12a456", null)]
        [InlineData("١٢٣٤٥٦", null)]
        [InlineData("", null)]
        [InlineData(null, null)]
        public void NormalizeCode_AcceptsExactlySixAsciiDigits(string input, string expected) =>
            Assert.Equal(expected, new Fixture().Method.NormalizeCode(input));

        [Fact]
        public void IsDeliveryBased_IsTrue() => Assert.True(new Fixture().Method.IsDeliveryBased);
    }
}
