using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.EmailChange.Models;
using RuntimeApps.Authentication.Features.EmailChange.Services;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.PasswordRecovery.Contracts;
using RuntimeApps.Authentication.Features.Reauthentication.Models;
using RuntimeApps.Authentication.Features.Reauthentication.Services;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
using TestUser = Microsoft.AspNetCore.Identity.IdentityUser<int>;

namespace RuntimeApps.Authentication.Test {
    public class EmailChangeServiceTest {
        private const string NewEmail = "new@example.com";
        private static readonly ReauthenticationModel Proof = new() { CurrentPassword = "right" };
        private static readonly DateTimeOffset Expiry = new(2026, 1, 1, 0, 10, 0, TimeSpan.Zero);

        private readonly TestUser _user = new() {
            Id = 1,
            Email = "old@example.com",
            UserName = "old@example.com",
            EmailConfirmed = true
        };
        private readonly Mock<IForgotPasswordVerificationWorkflow<TestUser, int>> _workflow = new();
        private readonly Mock<IUserEmailManager<TestUser>> _emails = new();
        private readonly Mock<IUserLockoutManager<TestUser>> _lockout = new();
        private readonly Mock<Reauthenticator<TestUser>> _reauthenticator;
        private readonly Mock<ISessionRevocationService<TestUser>> _sessions = new();
        private readonly RecordingEventPublisher _events = new();

        public EmailChangeServiceTest() {
            _reauthenticator = new Mock<Reauthenticator<TestUser>>(
                _lockout.Object, Mock.Of<IUserPasswordManager<TestUser>>(), Mock.Of<ISignInManager<TestUser>>(),
                Mock.Of<IUserLoginManager<TestUser>>(), Array.Empty<IExternalLoginProvider<TestUser>>());
            _reauthenticator.Setup(r => r.IsReauthenticatedAsync(It.IsAny<TestUser>(), It.IsAny<ReauthenticationModel>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);
            _emails.Setup(e => e.FindByEmailAsync(It.IsAny<string>())).ReturnsAsync((TestUser)null);
            _workflow.Setup(w => w.StartAsync(It.IsAny<TestUser>(), VerificationPurpose.EmailChange, VerificationChannel.Email, NewEmail, null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Success("real-handle", Expiry));
        }

        private EmailChangeService<TestUser, int> Sut(bool withSessionRevocation = true, bool requireReauthentication = true) =>
            new(_workflow.Object, _emails.Object, _lockout.Object, _reauthenticator.Object, new UpperInvariantLookupNormalizer(),
                Options.Create(new VerificationOptions()), new FixedTime(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero)),
                withSessionRevocation ? _sessions.Object : null, emailChangeOptions: Options.Create(new EmailChangeOptions { RequireReauthentication = requireReauthentication }), eventPublisher: _events);

        private void StartWillNotBeCalled() =>
            _workflow.Verify(w => w.StartAsync(It.IsAny<TestUser>(), It.IsAny<VerificationPurpose>(), It.IsAny<VerificationChannel>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);

        // ---- start ------------------------------------------------------------------------------------------------------

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("not-an-email")]
        [InlineData("Alice <alice@example.com>")]
        [InlineData("a@example.com, b@example.com")]
        public async Task Start_AnInvalidAddress_IsRejectedBeforeAnythingElseHappens(string input) {
            var result = await Sut().StartAsync(_user, input, Proof, TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.BadRequest, result.Code);
            Assert.Equal("InvalidEmail", Assert.Single(result.Errors).Code);
            _reauthenticator.Verify(r => r.IsReauthenticatedAsync(It.IsAny<TestUser>(), It.IsAny<ReauthenticationModel>(), It.IsAny<CancellationToken>()), Times.Never);
            StartWillNotBeCalled();
        }

        [Fact]
        public async Task Start_AnAddressThatIsTooLong_IsRejected() {
            var result = await Sut().StartAsync(_user, new string('a', 250) + "@example.com", Proof, TestContext.Current.CancellationToken);

            Assert.Equal("InvalidEmail", Assert.Single(result.Errors).Code);
        }

        [Fact]
        public async Task Start_ALockedAccount_IsRefusedWithoutCheckingTheProof() {
            _lockout.Setup(l => l.IsLockedOutAsync(_user)).ReturnsAsync(true);

            var result = await Sut().StartAsync(_user, NewEmail, Proof, TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.Locked, result.Code);
            Assert.Equal("AccountLocked", Assert.Single(result.Errors).Code);
            _reauthenticator.Verify(r => r.IsReauthenticatedAsync(It.IsAny<TestUser>(), It.IsAny<ReauthenticationModel>(), It.IsAny<CancellationToken>()), Times.Never);
            StartWillNotBeCalled();
        }

        [Fact]
        public async Task Start_WithoutFreshProof_IsForbidden_AndTheAddressIsNeverLookedUp() {
            _reauthenticator.Setup(r => r.IsReauthenticatedAsync(It.IsAny<TestUser>(), It.IsAny<ReauthenticationModel>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);

            var result = await Sut().StartAsync(_user, NewEmail, Proof, TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.Forbidden, result.Code);
            Assert.Equal("ReauthenticationRequired", Assert.Single(result.Errors).Code);
            _emails.Verify(e => e.FindByEmailAsync(It.IsAny<string>()), Times.Never);
            StartWillNotBeCalled();
        }

        [Fact]
        public async Task Start_WithReauthenticationTurnedOff_NeedsNoProof_ButStillSendsTheCode() {
            _reauthenticator.Setup(r => r.IsReauthenticatedAsync(It.IsAny<TestUser>(), It.IsAny<ReauthenticationModel>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);

            var result = await Sut(requireReauthentication: false).StartAsync(_user, NewEmail, null, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal("real-handle", result.Data.VerificationHandle);
            _reauthenticator.Verify(r => r.IsReauthenticatedAsync(It.IsAny<TestUser>(), It.IsAny<ReauthenticationModel>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task Start_WithReauthenticationTurnedOff_ALockedAccountIsStillRefused() {
            _lockout.Setup(l => l.IsLockedOutAsync(_user)).ReturnsAsync(true);

            var result = await Sut(requireReauthentication: false).StartAsync(_user, NewEmail, null, TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.Locked, result.Code);
        }

        [Fact]
        public async Task Start_WithReauthenticationTurnedOff_TheAddressRulesStillApply() {
            _emails.Setup(e => e.FindByEmailAsync(NewEmail)).ReturnsAsync(new TestUser {
                Id = 2,
                Email = NewEmail
            });
            var sut = Sut(requireReauthentication: false);

            var taken = await sut.StartAsync(_user, NewEmail, null, TestContext.Current.CancellationToken);
            var same = await sut.StartAsync(_user, "old@example.com", null, TestContext.Current.CancellationToken);

            Assert.NotEqual("real-handle", taken.Data.VerificationHandle);
            Assert.Equal("EmailUnchanged", Assert.Single(same.Errors).Code);
            StartWillNotBeCalled();
        }

        [Fact]
        public async Task Start_WithoutOptions_RequiresReauthenticationByDefault() {
            _reauthenticator.Setup(r => r.IsReauthenticatedAsync(It.IsAny<TestUser>(), It.IsAny<ReauthenticationModel>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(false);
            var sut = new EmailChangeService<TestUser, int>(_workflow.Object, _emails.Object, _lockout.Object, _reauthenticator.Object,
                new UpperInvariantLookupNormalizer(), Options.Create(new VerificationOptions()));

            var result = await sut.StartAsync(_user, NewEmail, Proof, TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.Forbidden, result.Code);
        }

        [Theory]
        [InlineData("old@example.com")]
        [InlineData("OLD@Example.com")]
        public async Task Start_TheCurrentAddress_IsRejected(string input) {
            var result = await Sut().StartAsync(_user, input, Proof, TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.BadRequest, result.Code);
            Assert.Equal("EmailUnchanged", Assert.Single(result.Errors).Code);
            StartWillNotBeCalled();
        }

        [Fact]
        public async Task Start_SendsTheCodeToTheNewAddress_AndReturnsTheHandle() {
            var result = await Sut().StartAsync(_user, "  new@example.com ", Proof, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal("real-handle", result.Data.VerificationHandle);
            Assert.Equal(Expiry, result.Data.ExpiresAt);
            _workflow.Verify(w => w.StartAsync(_user, VerificationPurpose.EmailChange, VerificationChannel.Email, NewEmail, null, null, It.IsAny<CancellationToken>()), Times.Once);
            _reauthenticator.Verify(r => r.IsReauthenticatedAsync(_user, Proof, It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task Start_AnAddressAnotherAccountHolds_GetsTheSameKindOfAnswer_AndNothingIsSent() {
            _emails.Setup(e => e.FindByEmailAsync(NewEmail)).ReturnsAsync(new TestUser {
                Id = 2,
                Email = NewEmail
            });

            var result = await Sut().StartAsync(_user, NewEmail, Proof, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.False(string.IsNullOrWhiteSpace(result.Data.VerificationHandle));
            Assert.NotEqual("real-handle", result.Data.VerificationHandle);
            Assert.Equal(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero).Add(new VerificationOptions().CodeLifetime), result.Data.ExpiresAt);
            StartWillNotBeCalled();
        }

        [Fact]
        public async Task Start_WhenTheSendLimitIsReached_StillLooksLikeSuccess() {
            _workflow.Setup(w => w.StartAsync(It.IsAny<TestUser>(), VerificationPurpose.EmailChange, VerificationChannel.Email, NewEmail, null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Failure(VerificationErrorCodes.RateLimited, "limit"));

            var result = await Sut().StartAsync(_user, NewEmail, Proof, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.NotEqual("real-handle", result.Data.VerificationHandle);
        }

        [Fact]
        public async Task Start_OtherWorkflowFailures_AreReported() {
            _workflow.Setup(w => w.StartAsync(It.IsAny<TestUser>(), VerificationPurpose.EmailChange, VerificationChannel.Email, NewEmail, null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Failure(VerificationErrorCodes.CodeGenerationFailed, "no code"));

            var result = await Sut().StartAsync(_user, NewEmail, Proof, TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.BadRequest, result.Code);
            Assert.Equal(VerificationErrorCodes.CodeGenerationFailed, Assert.Single(result.Errors).Code);
        }

        // ---- verify -----------------------------------------------------------------------------------------------------

        [Theory]
        [InlineData(null, "123456")]
        [InlineData("handle", null)]
        [InlineData("  ", "123456")]
        [InlineData("handle", " ")]
        public async Task Verify_MissingInput_IsInvalid_WithoutTouchingTheWorkflow(string handle, string code) {
            var result = await Sut().VerifyAsync(_user, handle, code, TestContext.Current.CancellationToken);

            Assert.Equal("InvalidEmailChange", Assert.Single(result.Errors).Code);
            _workflow.Verify(w => w.CheckAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<VerificationPurpose>(), It.IsAny<VerificationChannel>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task Verify_OversizedInput_IsInvalid() {
            var result = await Sut().VerifyAsync(_user, new string('h', 129), "123456", TestContext.Current.CancellationToken);

            Assert.Equal("InvalidEmailChange", Assert.Single(result.Errors).Code);
        }

        [Fact]
        public async Task Verify_AWrongOrUnusableCode_IsInvalid_AndNothingIsConsumedOrRevoked() {
            SetupCheck(Fail(VerificationErrorCodes.InvalidCode));

            var result = await Sut().VerifyAsync(_user, "handle", "000000", TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.BadRequest, result.Code);
            Assert.Equal("InvalidEmailChange", Assert.Single(result.Errors).Code);
            VerifyNeverConsumedOrRevoked();
        }

        [Fact]
        public async Task Verify_ARequestStartedByAnotherAccount_IsInvalid_AndNothingIsConsumedOrRevoked() {
            SetupCheck(new Result<TestUser>(new TestUser {
                Id = 2,
                Email = "someone@example.com"
            }));

            var result = await Sut().VerifyAsync(_user, "handle", "123456", TestContext.Current.CancellationToken);

            Assert.Equal("InvalidEmailChange", Assert.Single(result.Errors).Code);
            VerifyNeverConsumedOrRevoked();
        }

        [Fact]
        public async Task Verify_TheRightCode_ChangesTheEmailOnce_AndEndsEverySession() {
            SetupCheck(new Result<TestUser>(_user));
            SetupVerify(new Result<TestUser>(_user));

            var result = await Sut().VerifyAsync(_user, "handle", "123456", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            _workflow.Verify(w => w.VerifyAsync("handle", "123456", VerificationPurpose.EmailChange, VerificationChannel.Email, It.IsAny<CancellationToken>()), Times.Once);
            // The sessions are ended with a token that cannot cancel: the address has already changed.
            _sessions.Verify(s => s.RevokeAllSessionsAsync(_user, It.IsAny<string>(), CancellationToken.None), Times.Once);
        }

        [Fact]
        public async Task Verify_TheRightCode_PublishesEmailChanged_WithoutEitherAddress_BeforeSessionsEnd() {
            SetupCheck(new Result<TestUser>(_user));
            SetupVerify(new Result<TestUser>(_user));
            var publishedBeforeRevocation = false;
            _sessions.Setup(s => s.RevokeAllSessionsAsync(_user, It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .Callback(() => publishedBeforeRevocation = _events.Events.Count == 1)
                .Returns(Task.CompletedTask);

            Assert.True((await Sut().VerifyAsync(_user, "handle", "123456", TestContext.Current.CancellationToken)).Succeeded);

            var published = _events.Only<EmailChanged>();
            Assert.Equal(EmailChangeInitiator.User, published.Initiator);
            Assert.Equal("1", published.SubjectUserId);
            Assert.True(publishedBeforeRevocation);
            Assert.DoesNotContain("example.com", _events.Serialized());
            Assert.DoesNotContain("123456", _events.Serialized());
        }

        [Fact]
        public async Task Verify_WhenTheWorkflowRejectsTheRequest_PublishesNothing() {
            SetupCheck(new Result<TestUser>(_user));
            SetupVerify(Fail(VerificationErrorCodes.DestinationChanged));

            await Sut().VerifyAsync(_user, "handle", "123456", TestContext.Current.CancellationToken);

            Assert.Empty(_events.Events);
        }

        [Fact]
        public async Task Verify_WithoutASessionRevocationService_StillSucceeds() {
            SetupCheck(new Result<TestUser>(_user));
            SetupVerify(new Result<TestUser>(_user));

            var result = await Sut(withSessionRevocation: false).VerifyAsync(_user, "handle", "123456", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
        }

        [Theory]
        [InlineData(VerificationErrorCodes.Unavailable)]
        [InlineData(VerificationErrorCodes.InvalidCode)]
        [InlineData(VerificationErrorCodes.DestinationChanged)]
        public async Task Verify_WhenTheWorkflowRejectsTheRequest_IsInvalid_AndNothingIsRevoked(string code) {
            SetupCheck(new Result<TestUser>(_user));
            SetupVerify(Fail(code));

            var result = await Sut().VerifyAsync(_user, "handle", "123456", TestContext.Current.CancellationToken);

            Assert.Equal("InvalidEmailChange", Assert.Single(result.Errors).Code);
            _sessions.Verify(s => s.RevokeAllSessionsAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task Verify_WhenIdentityRejectsTheAddress_ItsErrorsAreReturned() {
            SetupCheck(new Result<TestUser>(_user));
            SetupVerify(new Result<TestUser>(ResultCode.BadRequest, [new IdentityError {
                Code = "InvalidEmail",
                Description = "bad"
            }]));

            var result = await Sut().VerifyAsync(_user, "handle", "123456", TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.BadRequest, result.Code);
            Assert.Equal("InvalidEmail", Assert.Single(result.Errors).Code);
            _sessions.Verify(s => s.RevokeAllSessionsAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        // ---- resend -----------------------------------------------------------------------------------------------------

        [Theory]
        [InlineData(null)]
        [InlineData(" ")]
        public async Task Resend_WithoutAHandle_IsInvalid(string handle) {
            var result = await Sut().ResendAsync(handle, TestContext.Current.CancellationToken);

            Assert.Equal(VerificationErrorCodes.InvalidHandle, Assert.Single(result.Errors).Code);
        }

        [Fact]
        public async Task Resend_ReturnsTheHandleAndTheNewExpiry() {
            _workflow.Setup(w => w.ResendAsync("handle", VerificationPurpose.EmailChange, VerificationChannel.Email, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Success("handle", Expiry));

            var result = await Sut().ResendAsync("handle", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal("handle", result.Data.VerificationHandle);
            Assert.Equal(Expiry, result.Data.ExpiresAt);
        }

        [Fact]
        public async Task Resend_BeforeTheCooldownEnds_ReportsThatItCannotBeResentYet() {
            _workflow.Setup(w => w.ResendAsync("handle", VerificationPurpose.EmailChange, VerificationChannel.Email, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Failure(VerificationErrorCodes.ResendUnavailable, "wait"));

            var result = await Sut().ResendAsync("handle", TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.BadRequest, result.Code);
            Assert.Equal(VerificationErrorCodes.ResendUnavailable, Assert.Single(result.Errors).Code);
        }

        // ---- helpers ----------------------------------------------------------------------------------------------------

        private static Result<TestUser> Fail(string code) => new(ResultCode.BadRequest, Result.CreateErrors(code, "failed"));

        private void SetupCheck(Result<TestUser> result) =>
            _workflow.Setup(w => w.CheckAsync(It.IsAny<string>(), It.IsAny<string>(), VerificationPurpose.EmailChange, VerificationChannel.Email, It.IsAny<CancellationToken>()))
                .ReturnsAsync(result);

        private void SetupVerify(Result<TestUser> result) =>
            _workflow.Setup(w => w.VerifyAsync(It.IsAny<string>(), It.IsAny<string>(), VerificationPurpose.EmailChange, VerificationChannel.Email, It.IsAny<CancellationToken>()))
                .ReturnsAsync(result);

        private void VerifyNeverConsumedOrRevoked() {
            _workflow.Verify(w => w.VerifyAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<VerificationPurpose>(), It.IsAny<VerificationChannel>(), It.IsAny<CancellationToken>()), Times.Never);
            _sessions.Verify(s => s.RevokeAllSessionsAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        private sealed class FixedTime(DateTimeOffset now): TimeProvider {
            public override DateTimeOffset GetUtcNow() => now;
        }
    }
}
