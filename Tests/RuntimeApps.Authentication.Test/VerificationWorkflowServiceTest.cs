using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using RuntimeApps.Authentication.EF.Features.Verification.Configurations;
using RuntimeApps.Authentication.EF.Features.Verification.Stores;
using RuntimeApps.Authentication.Features.PasswordRecovery.Models;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Features.Verification.Services;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
using PurposeHandler = RuntimeApps.Authentication.Features.Verification.Contracts.IVerificationPurposeHandler<Microsoft.AspNetCore.Identity.IdentityUser<int>, int>;
using TestUser = Microsoft.AspNetCore.Identity.IdentityUser<int>;
using Workflow = RuntimeApps.Authentication.Features.Verification.Services.VerificationWorkflowService<Microsoft.AspNetCore.Identity.IdentityUser<int>, int>;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// The verification workflow against the real EF store (SQLite), Data Protection verifier and code generator. Only the
    /// user managers and the delivery are replaced.
    /// </summary>
    public class VerificationWorkflowServiceTest {
        private const string OldEmail = "old@example.com";
        private const string NewEmail = "new@example.com";

        // ---- one-time, expiry, invalid, locked -------------------------------------------------------------------------

        [Fact]
        public async Task Verify_AcceptsACodeOnlyOnce() {
            await using var h = await Harness.CreateAsync();
            h.User.EmailConfirmed = false;
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.Registration, OldEmail);
            var code = h.Sender.LastCode;

            var first = await workflow.VerifyAsync(handle, code, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);
            var second = await workflow.VerifyAsync(handle, code, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.True(first.Succeeded);
            Assert.True(h.User.EmailConfirmed);
            Assert.False(second.Succeeded);
            Assert.Equal(VerificationErrorCodes.Unavailable, Assert.Single(second.Errors).Code);
            h.UserManager.Verify(manager => manager.UpdateAsync(h.User), Times.Once);
        }

        [Fact]
        public async Task Verify_AfterTheLifetime_IsUnavailable() {
            await using var h = await Harness.CreateAsync();
            h.User.EmailConfirmed = false;
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.Registration, OldEmail);

            h.Time.Advance(h.VerificationOptions.CodeLifetime + TimeSpan.FromSeconds(1));
            var result = await workflow.VerifyAsync(handle, h.Sender.LastCode, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.Equal(VerificationErrorCodes.Unavailable, Assert.Single(result.Errors).Code);
            Assert.False(h.User.EmailConfirmed);
        }

        [Fact]
        public async Task Verify_WrongCode_IsInvalidAndTheRequestLocksAfterTheMaximumAttempts() {
            await using var h = await Harness.CreateAsync();
            h.User.EmailConfirmed = false;
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.Registration, OldEmail);
            var code = h.Sender.LastCode;

            for(var attempt = 0; attempt < h.VerificationOptions.MaximumFailedAttempts; attempt++) {
                var wrong = await workflow.VerifyAsync(handle, Different(code), VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);
                Assert.Equal(VerificationErrorCodes.InvalidCode, Assert.Single(wrong.Errors).Code);
            }
            // The right code no longer helps once the request is locked.
            var locked = await workflow.VerifyAsync(handle, code, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.Equal(VerificationErrorCodes.Unavailable, Assert.Single(locked.Errors).Code);
            Assert.Equal(VerificationRequestStatus.Locked, (await h.Store.FindByHandleHashAsync(VerificationHandle.ComputeHash(handle), TestContext.Current.CancellationToken)).Status);
            Assert.False(h.User.EmailConfirmed);
        }

        [Fact]
        public async Task Verify_RequestThatCannotBeUsed_IsUnavailableAndAMissingCodeIsInvalid() {
            await using var h = await Harness.CreateAsync();
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.Registration, OldEmail);
            var code = h.Sender.LastCode;

            var unknown = await workflow.VerifyAsync(VerificationHandle.Create(), code, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);
            var otherPurpose = await workflow.VerifyAsync(handle, code, VerificationPurpose.PasswordReset, VerificationChannel.Email, TestContext.Current.CancellationToken);
            var otherChannel = await workflow.VerifyAsync(handle, code, VerificationPurpose.Registration, VerificationChannel.Sms, TestContext.Current.CancellationToken);
            var noCode = await workflow.VerifyAsync(handle, " ", VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.Equal(VerificationErrorCodes.Unavailable, Assert.Single(unknown.Errors).Code);
            Assert.Equal(VerificationErrorCodes.Unavailable, Assert.Single(otherPurpose.Errors).Code);
            Assert.Equal(VerificationErrorCodes.Unavailable, Assert.Single(otherChannel.Errors).Code);
            Assert.Equal(VerificationErrorCodes.InvalidCode, Assert.Single(noCode.Errors).Code);
        }

        [Fact]
        public async Task Verify_ConcurrentAttempts_CompleteTheRequestOnce() {
            await using var h = await Harness.CreateAsync();
            h.User.EmailConfirmed = false;
            var competitor = h.CreateWorkflow();
            var handle = await h.StartAsync(competitor, VerificationPurpose.Registration, OldEmail);
            var code = h.Sender.LastCode;

            // Both attempts read the pending request before either consumes it. The competing attempt runs to the end at the
            // moment the first one reaches the consume step, which is the interleaving the conditional update has to survive.
            Result<TestUser> competing = null;
            var racingStore = new InterceptingStore(h.Store) {
                BeforeFirstConsume = async () => competing = await competitor.VerifyAsync(
                    handle, code, VerificationPurpose.Registration, VerificationChannel.Email)
            };
            var outer = h.CreateWorkflow(racingStore);

            var losing = await outer.VerifyAsync(handle, code, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.True(competing.Succeeded);
            Assert.False(losing.Succeeded);
            Assert.Equal(VerificationErrorCodes.Unavailable, Assert.Single(losing.Errors).Code);
            h.UserManager.Verify(manager => manager.UpdateAsync(h.User), Times.Once);
        }

        // ---- throttling and resend --------------------------------------------------------------------------------------

        [Fact]
        public async Task Start_BeyondTheHourlySendLimit_IsRateLimitedAndSendsNothing() {
            await using var h = await Harness.CreateAsync();
            h.VerificationOptions.MaximumSendsPerHour = 1;
            var workflow = h.CreateWorkflow();
            await h.StartAsync(workflow, VerificationPurpose.Registration, OldEmail);

            var second = await workflow.StartAsync(h.User, VerificationPurpose.Registration, VerificationChannel.Email, OldEmail, cancellationToken: TestContext.Current.CancellationToken);

            Assert.False(second.Succeeded);
            Assert.Equal(VerificationErrorCodes.RateLimited, second.ErrorCode);
            Assert.Single(h.Sender.Sent);
        }

        [Fact]
        public async Task Resend_IsHeldBackByTheCooldownAndTheHourlyLimit_AndRotatesTheCode() {
            await using var h = await Harness.CreateAsync();
            h.User.EmailConfirmed = false;
            h.VerificationOptions.MaximumSendsPerHour = 2;
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.Registration, OldEmail);
            var firstCode = h.Sender.LastCode;

            var tooSoon = await workflow.ResendAsync(handle, VerificationPurpose.Registration, VerificationChannel.Email, cancellationToken: TestContext.Current.CancellationToken);
            h.Time.Advance(h.VerificationOptions.ResendCooldown + TimeSpan.FromSeconds(1));
            var resent = await workflow.ResendAsync(handle, VerificationPurpose.Registration, VerificationChannel.Email, cancellationToken: TestContext.Current.CancellationToken);
            var secondCode = h.Sender.LastCode;
            h.Time.Advance(h.VerificationOptions.ResendCooldown + TimeSpan.FromSeconds(1));
            var overLimit = await workflow.ResendAsync(handle, VerificationPurpose.Registration, VerificationChannel.Email, cancellationToken: TestContext.Current.CancellationToken);

            Assert.Equal(VerificationErrorCodes.ResendUnavailable, tooSoon.ErrorCode);
            Assert.True(resent.Succeeded);
            Assert.Equal(VerificationErrorCodes.ResendUnavailable, overLimit.ErrorCode);
            Assert.Equal(2, h.Sender.Sent.Count);

            if(firstCode != secondCode) {
                var old = await workflow.VerifyAsync(handle, firstCode, VerificationPurpose.Registration, VerificationChannel.Email, cancellationToken: TestContext.Current.CancellationToken);
                Assert.Equal(VerificationErrorCodes.InvalidCode, Assert.Single(old.Errors).Code);
            }
            var current = await workflow.VerifyAsync(handle, secondCode, VerificationPurpose.Registration, VerificationChannel.Email, cancellationToken: TestContext.Current.CancellationToken);
            Assert.True(current.Succeeded);
        }

        [Fact]
        public async Task Resend_OfARequestThatWasCompleted_IsUnavailable() {
            await using var h = await Harness.CreateAsync();
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.Registration, OldEmail);
            await workflow.VerifyAsync(handle, h.Sender.LastCode, VerificationPurpose.Registration, VerificationChannel.Email, cancellationToken: TestContext.Current.CancellationToken);
            h.Time.Advance(h.VerificationOptions.ResendCooldown + TimeSpan.FromSeconds(1));

            var result = await workflow.ResendAsync(handle, VerificationPurpose.Registration, VerificationChannel.Email, cancellationToken: TestContext.Current.CancellationToken);

            Assert.Equal(VerificationErrorCodes.Unavailable, result.ErrorCode);
            Assert.Single(h.Sender.Sent);
        }

        // ---- check without consuming ------------------------------------------------------------------------------------

        [Fact]
        public async Task Check_DoesNotConsume_AndUsesTheSameCodesAsVerify() {
            await using var h = await Harness.CreateAsync();
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.Registration, OldEmail);
            var code = h.Sender.LastCode;

            var wrong = await workflow.CheckAsync(handle, Different(code), VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);
            var unknown = await workflow.CheckAsync(VerificationHandle.Create(), code, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);
            var first = await workflow.CheckAsync(handle, code, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);
            var second = await workflow.CheckAsync(handle, code, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);
            var verified = await workflow.VerifyAsync(handle, code, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.Equal(VerificationErrorCodes.InvalidCode, Assert.Single(wrong.Errors).Code);
            Assert.Equal(VerificationErrorCodes.Unavailable, Assert.Single(unknown.Errors).Code);
            Assert.True(first.Succeeded);
            Assert.True(second.Succeeded);
            Assert.True(verified.Succeeded);
        }

        // ---- purpose handlers -------------------------------------------------------------------------------------------

        [Fact]
        public async Task PasswordReset_DoesNotSaveTheUser_AndNeedsAConfirmedEmail() {
            await using var h = await Harness.CreateAsync();
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.PasswordReset, OldEmail);
            var code = h.Sender.LastCode;
            Assert.Equal(VerificationTokenGeneratorType.Code, h.Sender.Sent.Single().Context.TokenGeneratorType);

            h.User.EmailConfirmed = false;
            var unconfirmed = await workflow.VerifyAsync(handle, code, VerificationPurpose.PasswordReset, VerificationChannel.Email, TestContext.Current.CancellationToken);
            h.User.EmailConfirmed = true;
            var confirmed = await workflow.VerifyAsync(handle, code, VerificationPurpose.PasswordReset, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.Equal(VerificationErrorCodes.Unavailable, Assert.Single(unconfirmed.Errors).Code);
            Assert.True(confirmed.Succeeded);
            h.UserManager.Verify(manager => manager.UpdateAsync(It.IsAny<TestUser>()), Times.Never);
        }

        [Fact]
        public async Task APurposeWithoutAHandler_IsCompletedBySavingTheUser() {
            await using var h = await Harness.CreateAsync();
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.PhoneChange, "+48123456789", VerificationChannel.Sms);

            var result = await workflow.VerifyAsync(handle, h.Sender.LastCode, VerificationPurpose.PhoneChange, VerificationChannel.Sms, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            h.UserManager.Verify(manager => manager.UpdateAsync(h.User), Times.Once);
        }

        [Fact]
        public async Task ASuppliedHandler_ReplacesTheBuiltInOneForItsPurpose() {
            await using var h = await Harness.CreateAsync();
            var custom = new Mock<PurposeHandler>();
            custom.SetupGet(handler => handler.Purpose).Returns(VerificationPurpose.Registration);
            custom.Setup(handler => handler.IsRequestCurrent(It.IsAny<TestUser>(), It.IsAny<VerificationRequest<int>>())).Returns(true);
            custom.Setup(handler => handler.CompleteAsync(It.IsAny<TestUser>(), It.IsAny<VerificationRequest<int>>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result<TestUser>(h.User));
            var workflow = h.CreateWorkflow(handlers: [custom.Object]);
            h.User.EmailConfirmed = false;
            var handle = await h.StartAsync(workflow, VerificationPurpose.Registration, OldEmail);

            var result = await workflow.VerifyAsync(handle, h.Sender.LastCode, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.False(h.User.EmailConfirmed);
            custom.Verify(handler => handler.CompleteAsync(h.User, It.IsAny<VerificationRequest<int>>(), It.IsAny<CancellationToken>()), Times.Once);
        }

        // ---- email change -----------------------------------------------------------------------------------------------

        [Fact]
        public async Task EmailChange_LeavesTheAccountAloneUntilTheCodeIsAccepted() {
            await using var h = await Harness.CreateAsync();
            var workflow = h.CreateWorkflow();

            var handle = await h.StartAsync(workflow, VerificationPurpose.EmailChange, NewEmail);
            var wrong = await workflow.VerifyAsync(handle, Different(h.Sender.LastCode), VerificationPurpose.EmailChange, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.Equal(NewEmail, h.Sender.Sent.Single().Context.Destination);
            Assert.False(wrong.Succeeded);
            Assert.Equal(OldEmail, h.User.Email);
            h.EmailManager.Verify(manager => manager.ChangeEmailAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<string>()), Times.Never);
            h.UserManager.Verify(manager => manager.UpdateAsync(It.IsAny<TestUser>()), Times.Never);
        }

        [Fact]
        public async Task EmailChange_ChangesTheEmailOnce_AndTheUserNameFollowsWhenItWasTheOldEmail() {
            await using var h = await Harness.CreateAsync();
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.EmailChange, NewEmail);
            var code = h.Sender.LastCode;

            var first = await workflow.VerifyAsync(handle, code, VerificationPurpose.EmailChange, VerificationChannel.Email, TestContext.Current.CancellationToken);
            var replay = await workflow.VerifyAsync(handle, code, VerificationPurpose.EmailChange, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.True(first.Succeeded);
            Assert.Equal(NewEmail, h.User.Email);
            Assert.Equal(NewEmail, h.User.UserName);
            Assert.True(h.User.EmailConfirmed);
            Assert.Equal(VerificationErrorCodes.Unavailable, Assert.Single(replay.Errors).Code);
            h.EmailManager.Verify(manager => manager.ChangeEmailAsync(h.User, NewEmail, Harness.IdentityToken), Times.Once);
        }

        [Fact]
        public async Task EmailChange_KeepsAUserNameThatWasNotTheOldEmail() {
            await using var h = await Harness.CreateAsync();
            h.User.UserName = "amin";
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.EmailChange, NewEmail);

            var result = await workflow.VerifyAsync(handle, h.Sender.LastCode, VerificationPurpose.EmailChange, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal(NewEmail, h.User.Email);
            Assert.Equal("amin", h.User.UserName);
        }

        [Fact]
        public async Task EmailChange_AddressHeldByAnotherAccount_IsUnavailableAndChangesNothing() {
            await using var h = await Harness.CreateAsync();
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.EmailChange, NewEmail);
            h.EmailManager.Setup(manager => manager.FindByEmailAsync(NewEmail)).ReturnsAsync(new TestUser {
                Id = 2,
                Email = NewEmail
            });

            var result = await workflow.VerifyAsync(handle, h.Sender.LastCode, VerificationPurpose.EmailChange, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.Equal(VerificationErrorCodes.Unavailable, Assert.Single(result.Errors).Code);
            Assert.Equal(OldEmail, h.User.Email);
            h.EmailManager.Verify(manager => manager.ChangeEmailAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<string>()), Times.Never);
        }

        [Fact]
        public async Task EmailChange_DuplicateReportedByIdentity_IsUnavailableAndTheUserIsRestored() {
            await using var h = await Harness.CreateAsync();
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.EmailChange, NewEmail);
            h.EmailManager.Setup(manager => manager.ChangeEmailAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<string>()))
                .Callback<TestUser, string, string>((user, email, _) => { user.Email = email; user.EmailConfirmed = true; })
                .ReturnsAsync(IdentityResult.Failed(new IdentityError { Code = "DuplicateEmail" }));
            h.User.EmailConfirmed = false;

            var result = await workflow.VerifyAsync(handle, h.Sender.LastCode, VerificationPurpose.EmailChange, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.Equal(VerificationErrorCodes.Unavailable, Assert.Single(result.Errors).Code);
            Assert.Equal(OldEmail, h.User.Email);
            Assert.Equal(OldEmail, h.User.UserName);
            Assert.False(h.User.EmailConfirmed);
        }

        [Fact]
        public async Task EmailChange_OtherIdentityFailure_ReturnsItsErrors() {
            await using var h = await Harness.CreateAsync();
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.EmailChange, NewEmail);
            h.EmailManager.Setup(manager => manager.ChangeEmailAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<string>()))
                .ReturnsAsync(IdentityResult.Failed(new IdentityError { Code = "InvalidEmail" }));

            var result = await workflow.VerifyAsync(handle, h.Sender.LastCode, VerificationPurpose.EmailChange, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.BadRequest, result.Code);
            Assert.Equal("InvalidEmail", Assert.Single(result.Errors).Code);
        }

        [Fact]
        public async Task EmailChange_ToTheCurrentAddress_CannotBeCompleted() {
            await using var h = await Harness.CreateAsync();
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.EmailChange, "OLD@example.com");

            var result = await workflow.VerifyAsync(handle, h.Sender.LastCode, VerificationPurpose.EmailChange, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.Equal(VerificationErrorCodes.Unavailable, Assert.Single(result.Errors).Code);
            h.EmailManager.Verify(manager => manager.ChangeEmailAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<string>()), Times.Never);
        }

        [Fact]
        public async Task EmailChange_StartingAnotherChange_EndsThePendingOne() {
            await using var h = await Harness.CreateAsync();
            var workflow = h.CreateWorkflow();
            var firstHandle = await h.StartAsync(workflow, VerificationPurpose.EmailChange, "first@example.com");
            var firstCode = h.Sender.LastCode;
            var secondHandle = await h.StartAsync(workflow, VerificationPurpose.EmailChange, "second@example.com");
            var secondCode = h.Sender.LastCode;

            var superseded = await workflow.VerifyAsync(firstHandle, firstCode, VerificationPurpose.EmailChange, VerificationChannel.Email, TestContext.Current.CancellationToken);
            var current = await workflow.VerifyAsync(secondHandle, secondCode, VerificationPurpose.EmailChange, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.Equal(VerificationErrorCodes.Unavailable, Assert.Single(superseded.Errors).Code);
            Assert.True(current.Succeeded);
            Assert.Equal("second@example.com", h.User.Email);
            h.EmailManager.Verify(manager => manager.ChangeEmailAsync(It.IsAny<TestUser>(), "first@example.com", It.IsAny<string>()), Times.Never);
        }

        [Fact]
        public async Task Registration_StartingAnotherRequestForAnotherDestination_KeepsThePendingOne() {
            await using var h = await Harness.CreateAsync();
            h.User.EmailConfirmed = false;
            var workflow = h.CreateWorkflow();
            var handle = await h.StartAsync(workflow, VerificationPurpose.Registration, OldEmail);
            var code = h.Sender.LastCode;
            await h.StartAsync(workflow, VerificationPurpose.Registration, "other@example.com");

            var result = await workflow.VerifyAsync(handle, code, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
        }

        // ---- helpers ----------------------------------------------------------------------------------------------------

        private static string Different(string code) => code[0] == '0' ? "1" + code[1..] : "0" + code[1..];

        private sealed class ManualTimeProvider(DateTimeOffset start): TimeProvider {
            private DateTimeOffset _now = start;
            public override DateTimeOffset GetUtcNow() => _now;
            public void Advance(TimeSpan by) => _now += by;
        }

        private sealed class CapturingSender: IVerificationSender<TestUser, int> {
            public List<(VerificationCodeContext<TestUser, int> Context, string Code)> Sent { get; } = [];
            public string LastCode => Sent[^1].Code;

            public Task SendAsync(VerificationCodeContext<TestUser, int> context,
                                  string code,
                                  DateTimeOffset expiresAt,
                                  CancellationToken cancellationToken = default) {
                Sent.Add((context, code));
                return Task.CompletedTask;
            }
        }

        /// <summary>Forwards to the real store, and lets a test act just before the first consume.</summary>
        private sealed class InterceptingStore(IVerificationRequestStore<int> inner): IVerificationRequestStore<int> {
            private bool _fired;
            public Func<Task> BeforeFirstConsume { get; init; }

            public Task<bool> TryCreateAsync(VerificationRequest<int> request,
                                             DateTimeOffset sendsSince,
                                             int maximumSendsPerHour,
                                             CancellationToken cancellationToken = default) =>
                inner.TryCreateAsync(request, sendsSince, maximumSendsPerHour, cancellationToken);

            public Task<bool> TrySetInitialVerifierAsync(int requestId,
                                                         string verifier,
                                                         DateTimeOffset sentAt,
                                                         DateTimeOffset expiresAt,
                                                         CancellationToken cancellationToken = default) =>
                inner.TrySetInitialVerifierAsync(requestId, verifier, sentAt, expiresAt, cancellationToken);

            public Task<VerificationRequest<int>> FindByHandleHashAsync(string handleHash, CancellationToken cancellationToken = default) =>
                inner.FindByHandleHashAsync(handleHash, cancellationToken);

            public Task<bool> TryResendAsync(int requestId,
                                             int expectedCodeVersion,
                                             string newCodeVerifier,
                                             DateTimeOffset now,
                                             DateTimeOffset expiresAt,
                                             TimeSpan resendCooldown,
                                             DateTimeOffset sendsSince,
                                             int maximumSendsPerHour,
                                             CancellationToken cancellationToken = default) =>
                inner.TryResendAsync(requestId, expectedCodeVersion, newCodeVerifier, now, expiresAt, resendCooldown, sendsSince, maximumSendsPerHour, cancellationToken);

            public Task<bool> TryIncrementFailedAttemptsAsync(int requestId,
                                                              int expectedCodeVersion,
                                                              int maximumFailedAttempts,
                                                              DateTimeOffset now,
                                                              CancellationToken cancellationToken = default) =>
                inner.TryIncrementFailedAttemptsAsync(requestId, expectedCodeVersion, maximumFailedAttempts, now, cancellationToken);

            public async Task<bool> TryConsumeAsync(int requestId,
                                                    int expectedCodeVersion,
                                                    DateTimeOffset now,
                                                    CancellationToken cancellationToken = default) {
                if(!_fired && BeforeFirstConsume != null) {
                    _fired = true;
                    await BeforeFirstConsume();
                }
                return await inner.TryConsumeAsync(requestId, expectedCodeVersion, now, cancellationToken);
            }

            public Task SupersedePendingAsync(int userId,
                                              VerificationPurpose purpose,
                                              VerificationChannel channel,
                                              string normalizedDestination,
                                              CancellationToken cancellationToken = default) =>
                inner.SupersedePendingAsync(userId, purpose, channel, normalizedDestination, cancellationToken);

            public Task SupersedeOtherPendingAsync(int userId,
                                                   VerificationPurpose purpose,
                                                   VerificationChannel channel,
                                                   int keepRequestId,
                                                   CancellationToken cancellationToken = default) =>
                inner.SupersedeOtherPendingAsync(userId, purpose, channel, keepRequestId, cancellationToken);
        }

        // ---- authentication events ----

        [Fact]
        public async Task Events_StartAndVerify_PublishStartedThenSucceeded_WithoutCodeHandleOrDestination() {
            await using var h = await Harness.CreateAsync();
            h.User.EmailConfirmed = false;
            var events = new RecordingEventPublisher();
            var workflow = h.CreateWorkflow(events: events);

            var handle = await h.StartAsync(workflow, VerificationPurpose.Registration, OldEmail);
            var code = h.Sender.LastCode;
            var verified = await workflow.VerifyAsync(handle, code, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.True(verified.Succeeded);
            var started = Assert.IsType<RuntimeApps.Authentication.Features.AuthenticationEvents.Models.VerificationStarted>(events.Events[0]);
            Assert.Equal(VerificationPurpose.Registration, started.Purpose);
            Assert.Equal(VerificationChannel.Email, started.Channel);
            Assert.Equal("1", started.SubjectUserId);
            var succeeded = Assert.IsType<RuntimeApps.Authentication.Features.AuthenticationEvents.Models.VerificationSucceeded>(events.Events[1]);
            Assert.Equal("1", succeeded.SubjectUserId);
            Assert.Equal(2, events.Events.Count);
            var serialized = events.Serialized();
            Assert.DoesNotContain(code, serialized);
            Assert.DoesNotContain(handle, serialized);
            Assert.DoesNotContain(OldEmail, serialized);
        }

        [Fact]
        public async Task Events_WrongCode_PublishesInvalidCodeWithTheSubject_AndNoCode() {
            await using var h = await Harness.CreateAsync();
            h.User.EmailConfirmed = false;
            var events = new RecordingEventPublisher();
            var workflow = h.CreateWorkflow(events: events);
            var handle = await h.StartAsync(workflow, VerificationPurpose.Registration, OldEmail);
            var realCode = h.Sender.LastCode;
            // Not all zeros: an empty event id serializes as zeros and would match by accident.
            var wrongCode = realCode == "135790" ? "246801" : "135790";

            var result = await workflow.VerifyAsync(handle, wrongCode, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.Equal(VerificationErrorCodes.InvalidCode, Assert.Single(result.Errors).Code);
            var failed = Assert.IsType<RuntimeApps.Authentication.Features.AuthenticationEvents.Models.VerificationFailed>(events.Events[^1]);
            Assert.Equal(VerificationErrorCodes.InvalidCode, failed.Reason);
            Assert.Equal("1", failed.SubjectUserId);
            Assert.DoesNotContain(wrongCode, events.Serialized());
            Assert.DoesNotContain(realCode, events.Serialized());
        }

        [Fact]
        public async Task Events_UnknownHandle_PublishesUnavailableWithoutSubject() {
            await using var h = await Harness.CreateAsync();
            var events = new RecordingEventPublisher();
            var workflow = h.CreateWorkflow(events: events);

            var result = await workflow.VerifyAsync("no-such-handle-VALUE", "123456", VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.False(result.Succeeded);
            var failed = events.Only<RuntimeApps.Authentication.Features.AuthenticationEvents.Models.VerificationFailed>();
            Assert.Equal(VerificationErrorCodes.Unavailable, failed.Reason);
            Assert.Null(failed.SubjectUserId);
            Assert.DoesNotContain("no-such-handle-VALUE", events.Serialized());
        }

        [Fact]
        public async Task Events_Check_PublishesNothingOnSuccess_BecauseNothingIsConsumed() {
            await using var h = await Harness.CreateAsync();
            var events = new RecordingEventPublisher();
            var workflow = h.CreateWorkflow(events: events);
            var handle = await h.StartAsync(workflow, VerificationPurpose.Registration, OldEmail);

            var checkedResult = await workflow.CheckAsync(handle, h.Sender.LastCode, VerificationPurpose.Registration, VerificationChannel.Email, TestContext.Current.CancellationToken);

            Assert.True(checkedResult.Succeeded);
            Assert.IsType<RuntimeApps.Authentication.Features.AuthenticationEvents.Models.VerificationStarted>(Assert.Single(events.Events));
        }

        private sealed class Harness: IAsyncDisposable {
            public const string IdentityToken = "identity-change-email-token";

            private readonly SqliteConnection _connection;
            private readonly TestDbContext _db;
            private readonly IDataProtectionProvider _dataProtection;

            public EfVerificationRequestStore<TestDbContext, int> Store { get; }
            public ManualTimeProvider Time { get; } = new(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
            public CapturingSender Sender { get; } = new();
            public VerificationOptions VerificationOptions { get; } = new() {
                MaximumFailedAttempts = 3,
                ResendCooldown = TimeSpan.FromSeconds(30),
                MaximumSendsPerHour = 5
            };
            public TestUser User { get; } = new() {
                Id = 1,
                Email = OldEmail,
                UserName = OldEmail,
                EmailConfirmed = true
            };
            public Mock<IUserManager<TestUser>> UserManager { get; } = new();
            public Mock<IUserEmailManager<TestUser>> EmailManager { get; }
            public Mock<IUserPasswordManager<TestUser>> PasswordManager { get; } = new();

            private Harness(SqliteConnection connection, TestDbContext db) {
                _connection = connection;
                _db = db;
                Store = new EfVerificationRequestStore<TestDbContext, int>(db);
                var services = new ServiceCollection();
                services.AddDataProtection().UseEphemeralDataProtectionProvider();
                _dataProtection = services.BuildServiceProvider().GetRequiredService<IDataProtectionProvider>();

                // The same object answers for both manager contracts, like the library's registration of one scoped manager.
                EmailManager = UserManager.As<IUserEmailManager<TestUser>>();
                UserManager.Setup(manager => manager.FindByIdAsync("1")).ReturnsAsync(User);
                UserManager.Setup(manager => manager.UpdateAsync(It.IsAny<TestUser>())).ReturnsAsync(IdentityResult.Success);
                EmailManager.Setup(manager => manager.FindByEmailAsync(It.IsAny<string>())).ReturnsAsync((TestUser)null);
                EmailManager.Setup(manager => manager.GenerateChangeEmailTokenAsync(It.IsAny<TestUser>(), It.IsAny<string>())).ReturnsAsync(IdentityToken);
                EmailManager.Setup(manager => manager.ChangeEmailAsync(It.IsAny<TestUser>(), It.IsAny<string>(), IdentityToken))
                    .Callback<TestUser, string, string>((user, email, _) => { user.Email = email; user.EmailConfirmed = true; })
                    .ReturnsAsync(IdentityResult.Success);
            }

            public static async Task<Harness> CreateAsync() {
                var connection = new SqliteConnection("Data Source=:memory:");
                await connection.OpenAsync();
                var db = new TestDbContext(new DbContextOptionsBuilder<TestDbContext>().UseSqlite(connection).Options);
                await db.Database.EnsureCreatedAsync();
                return new Harness(connection, db);
            }

            public Workflow CreateWorkflow(IVerificationRequestStore<int> store = null, IEnumerable<PurposeHandler> handlers = null, RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts.IAuthenticationEventPublisher events = null) =>
                new(store ?? Store,
                    new RandomVerificationCodeGenerator<TestUser, int>(),
                    new DataProtectionVerificationCodeVerifier<int>(_dataProtection),
                    Sender,
                    UserManager.Object,
                    PasswordManager.Object,
                    new UpperInvariantLookupNormalizer(),
                    Microsoft.Extensions.Options.Options.Create(VerificationOptions),
                    Microsoft.Extensions.Options.Options.Create(new ForgotPasswordOptions()),
                    Time,
                    handlers,
                    events);

            public async Task<string> StartAsync(Workflow workflow,
                                                 VerificationPurpose purpose,
                                                 string destination,
                                                 VerificationChannel channel = VerificationChannel.Email) {
                var result = await workflow.StartAsync(User, purpose, channel, destination);
                Assert.True(result.Succeeded, result.ErrorCode);
                return result.VerificationHandle;
            }

            public async ValueTask DisposeAsync() {
                await _db.DisposeAsync();
                await _connection.DisposeAsync();
            }
        }

        private sealed class TestDbContext(DbContextOptions<TestDbContext> options)
            : IdentityDbContext<TestUser, IdentityRole<int>, int>(options) {
            protected override void OnModelCreating(ModelBuilder modelBuilder) {
                base.OnModelCreating(modelBuilder);
                modelBuilder.AddVerificationRequestEntity<int>();
            }
        }
    }
}
