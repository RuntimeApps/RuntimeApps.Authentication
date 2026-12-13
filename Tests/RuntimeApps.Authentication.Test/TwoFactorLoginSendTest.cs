using Moq;
using RuntimeApps.Authentication.Features.TwoFactor.Models;

namespace RuntimeApps.Authentication.Test {
    /// <summary>Delivering a login code for a pending challenge: eligibility, throttling and what is (not) revealed.</summary>
    public class TwoFactorLoginSendTest {
        private static async Task<(TwoFactorLoginHarness Harness, string Handle)> ReadyAsync(Action<TwoFactorOptions> configure = null) {
            var h = await TwoFactorLoginHarness.CreateAsync(configure);
            h.Email.Enrolled = true;
            return (h, await h.StartChallengeAsync());
        }

        [Fact]
        public async Task Send_ForAValidChallengeAndEnrolledMethod_DeliversOnce_AndIsNotAnAttempt() {
            var (h, handle) = await ReadyAsync();
            await using var _ = h;

            var outcome = await h.SendAsync(handle);

            Assert.Equal(TwoFactorSendOutcome.Sent, outcome);
            Assert.Equal(1, h.Email.SendCalls);
            var stored = await h.StoredChallengeAsync(handle);
            Assert.Equal(1, stored.SendCount);
            Assert.Equal(0, stored.Attempts);
            Assert.Equal(TwoFactorChallengeStatus.Pending, stored.Status);
            h.VerifyNoSessionWasIssued();
        }

        [Fact]
        public async Task Send_MethodNameIsCaseInsensitive() {
            var (h, handle) = await ReadyAsync();
            await using var _ = h;

            Assert.Equal(TwoFactorSendOutcome.Sent, await h.SendAsync(handle, "EMAIL"));
        }

        [Fact]
        public async Task Send_SecondRequestInsideTheCooldown_IsThrottled_AndAllowedAfterIt() {
            var (h, handle) = await ReadyAsync();
            await using var _ = h;
            Assert.Equal(TwoFactorSendOutcome.Sent, await h.SendAsync(handle));

            h.Clock.Advance(TimeSpan.FromSeconds(10));
            Assert.Equal(TwoFactorSendOutcome.Throttled, await h.SendAsync(handle));
            Assert.Equal(1, h.Email.SendCalls);

            h.Clock.Advance(TimeSpan.FromSeconds(25));
            Assert.Equal(TwoFactorSendOutcome.Sent, await h.SendAsync(handle));
            Assert.Equal(2, h.Email.SendCalls);
        }

        [Fact]
        public async Task Send_StopsAtTheConfiguredMaximumPerChallenge() {
            var (h, handle) = await ReadyAsync(o => { o.MaxSendsPerChallenge = 2; o.SendCooldown = TimeSpan.FromSeconds(5); o.UserSendCooldown = TimeSpan.Zero; });
            await using var _ = h;

            Assert.Equal(TwoFactorSendOutcome.Sent, await h.SendAsync(handle));
            h.Clock.Advance(TimeSpan.FromSeconds(6));
            Assert.Equal(TwoFactorSendOutcome.Sent, await h.SendAsync(handle));
            h.Clock.Advance(TimeSpan.FromSeconds(6));
            Assert.Equal(TwoFactorSendOutcome.Throttled, await h.SendAsync(handle));

            Assert.Equal(2, h.Email.SendCalls);
        }

        [Fact]
        public async Task Send_AcrossChallengesOfTheSameUser_IsThrottledByTheUserCooldown() {
            var (h, first) = await ReadyAsync();
            await using var _ = h;
            var second = await h.StartChallengeAsync();

            Assert.Equal(TwoFactorSendOutcome.Sent, await h.SendAsync(first));
            h.Clock.Advance(TimeSpan.FromSeconds(3));
            Assert.Equal(TwoFactorSendOutcome.Throttled, await h.SendAsync(second));
            h.Clock.Advance(TimeSpan.FromSeconds(8));
            Assert.Equal(TwoFactorSendOutcome.Sent, await h.SendAsync(second));
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("   ")]
        public async Task Send_BlankChallenge_IsRejected(string challenge) {
            var (h, _) = await ReadyAsync();
            await using var _h = h;

            Assert.Equal(TwoFactorSendOutcome.Rejected, await h.SendAsync(challenge));
            Assert.Equal(0, h.Email.SendCalls);
        }

        [Fact]
        public async Task Send_OversizedInputs_AreRejectedWithoutLookup() {
            var (h, handle) = await ReadyAsync();
            await using var _ = h;

            Assert.Equal(TwoFactorSendOutcome.Rejected, await h.SendAsync(new string('a', 257)));
            Assert.Equal(TwoFactorSendOutcome.Rejected, await h.SendAsync(handle, new string('a', 33)));
            Assert.Equal(0, h.Email.SendCalls);
        }

        [Fact]
        public async Task Send_UnknownChallenge_IsRejected() {
            var (h, _) = await ReadyAsync();
            await using var _h = h;

            Assert.Equal(TwoFactorSendOutcome.Rejected, await h.SendAsync("not-a-real-challenge"));
            Assert.Equal(0, h.Email.SendCalls);
        }

        [Fact]
        public async Task Send_ExpiredChallenge_IsRejected() {
            var (h, handle) = await ReadyAsync();
            await using var _ = h;
            h.Clock.Advance(h.Options.ChallengeLifetime + TimeSpan.FromSeconds(1));

            Assert.Equal(TwoFactorSendOutcome.Rejected, await h.SendAsync(handle));
            Assert.Equal(0, h.Email.SendCalls);
        }

        [Fact]
        public async Task Send_CompletedChallenge_IsRejected() {
            var (h, handle) = await ReadyAsync();
            await using var _ = h;
            Assert.True((await h.CompleteAsync(handle)).Succeeded);

            Assert.Equal(TwoFactorSendOutcome.Rejected, await h.SendAsync(handle));
            Assert.Equal(0, h.Email.SendCalls);
        }

        [Fact]
        public async Task Send_ForAMethodThatDoesNotDeliver_UnknownOrUnenrolled_IsRejected_WithoutSpendingTheLimits() {
            var (h, handle) = await ReadyAsync();
            await using var _ = h;
            h.Email.Enrolled = false;

            Assert.Equal(TwoFactorSendOutcome.Rejected, await h.SendAsync(handle, "authenticator"));
            Assert.Equal(TwoFactorSendOutcome.Rejected, await h.SendAsync(handle, "sms"));
            Assert.Equal(TwoFactorSendOutcome.Rejected, await h.SendAsync(handle, "email"));

            Assert.Equal(0, h.Email.SendCalls);
            Assert.Equal(0, (await h.StoredChallengeAsync(handle)).SendCount);
        }

        [Fact]
        public async Task Send_ForALockedOutOrMissingUser_IsRejected() {
            var (h, handle) = await ReadyAsync();
            await using var _ = h;

            h.LockedOut = true;
            Assert.Equal(TwoFactorSendOutcome.Rejected, await h.SendAsync(handle));
            h.LockedOut = false;
            h.UserExists = false;
            Assert.Equal(TwoFactorSendOutcome.Rejected, await h.SendAsync(handle));

            Assert.Equal(0, h.Email.SendCalls);
        }

        [Fact]
        public async Task Send_WhenDeliveryFails_ThrowsButTheReservationStaysSpent() {
            var (h, handle) = await ReadyAsync();
            await using var _ = h;
            h.Email.SendException = new InvalidOperationException("smtp down");

            await Assert.ThrowsAsync<InvalidOperationException>(() => h.SendAsync(handle));

            Assert.Equal(1, (await h.StoredChallengeAsync(handle)).SendCount);
            h.Email.SendException = null;
            Assert.Equal(TwoFactorSendOutcome.Throttled, await h.SendAsync(handle));
        }

        [Fact]
        public async Task Send_WhenCancelledBeforeStart_DeliversNothingAndSpendsNothing() {
            var (h, handle) = await ReadyAsync();
            await using var _ = h;
            using var cts = new CancellationTokenSource();
            await cts.CancelAsync();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => h.Service.SendCodeAsync(handle, "email", cts.Token));

            Assert.Equal(0, h.Email.SendCalls);
            Assert.Equal(0, (await h.StoredChallengeAsync(handle)).SendCount);
        }

        [Fact]
        public async Task Send_ThenComplete_WorksWithTheDeliveredMethod() {
            var (h, handle) = await ReadyAsync();
            await using var _ = h;
            Assert.Equal(TwoFactorSendOutcome.Sent, await h.SendAsync(handle));

            var result = await h.CompleteAsync(handle, "654321", "email");

            Assert.True(result.Succeeded);
            h.Issuer.Verify(i => i.IssueAsync(h.User, It.IsAny<CancellationToken>()), Times.Once);
        }
    }
}
