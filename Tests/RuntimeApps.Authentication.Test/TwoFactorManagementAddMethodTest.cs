using Microsoft.AspNetCore.Identity;
using Moq;
using RuntimeApps.Authentication.Features.TwoFactor.Models;
using RuntimeApps.Authentication.Shared.Models;

namespace RuntimeApps.Authentication.Test {
    /// <summary>Adding a delivery method (here "sms") to an account that already has two-factor on.</summary>
    public class TwoFactorManagementAddMethodTest {
        private static TwoFactorSetupModel StepUp(string method = "authenticator", string code = "123456") =>
            new() {
                CurrentPassword = "password",
                CurrentMethod = method,
                CurrentCode = code
            };

        private static async Task<TwoFactorManagementHarness> EnabledAsync() {
            var h = await TwoFactorManagementHarness.CreateAsync();
            h.Enabled = true;
            h.Authenticator.Enrolled = true;
            return h;
        }

        // ---- begin ----

        [Fact]
        public async Task Begin_WithAFreshProofAndACurrentCode_StartsTheMethod_WithoutTouchingTheFlagOrOtherMethods() {
            await using var h = await EnabledAsync();

            var result = await h.Service.BeginSetupAsync(h.User, "sms", StepUp(), h.Token);

            Assert.True(result.Succeeded);
            Assert.Equal(1, h.Other.BeginCalls);
            Assert.Equal(1, await h.LedgerCountAsync());
            Assert.Equal(0, h.Authenticator.ClearCalls);
            h.TwoFactor.Verify(t => t.SetTwoFactorEnabledAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<bool>()), Times.Never);
        }

        [Theory]
        [InlineData(null, null)]
        [InlineData("authenticator", null)]
        [InlineData(null, "123456")]
        [InlineData(" ", "123456")]
        [InlineData("authenticator", " ")]
        public async Task Begin_WithoutACompleteCurrentMethodAndCode_IsBadRequest_AndNothingStarts(string method, string code) {
            await using var h = await EnabledAsync();

            var result = await h.Service.BeginSetupAsync(h.User, "sms", StepUp(method, code), h.Token);

            Assert.Equal(ResultCode.BadRequest, result.Code);
            Assert.Equal("InvalidTwoFactorRequest", result.Errors.Single().Code);
            Assert.Equal(0, h.Other.BeginCalls);
            Assert.Equal(0, await h.LedgerCountAsync());
        }

        [Fact]
        public async Task Begin_WithAWrongCurrentCode_IsForbidden_CountsAFailure_AndStartsNothing() {
            await using var h = await EnabledAsync();

            var result = await h.Service.BeginSetupAsync(h.User, "sms", StepUp(code: "000000"), h.Token);

            Assert.Equal(ResultCode.Forbidden, result.Code);
            Assert.Equal("InvalidCode", result.Errors.Single().Code);
            h.VerifyFailureCounted(Times.Once());
            Assert.Equal(0, h.Other.BeginCalls);
            Assert.Equal(0, await h.LedgerCountAsync());
        }

        [Fact]
        public async Task Begin_ReplayingTheSameCurrentCode_IsForbidden_AndCounted() {
            await using var h = await EnabledAsync();
            Assert.True((await h.Service.BeginSetupAsync(h.User, "sms", StepUp(), h.Token)).Succeeded);
            h.Other.Enrolled = false;

            var replay = await h.Service.BeginSetupAsync(h.User, "sms", StepUp(), h.Token);

            Assert.Equal(ResultCode.Forbidden, replay.Code);
            h.VerifyFailureCounted(Times.Once());
            Assert.Equal(1, h.Other.BeginCalls);
        }

        [Fact]
        public async Task Begin_WithACurrentMethodThatIsNotEnrolled_OrUnknown_IsRejected_WithoutVerifyingAnything() {
            await using var h = await EnabledAsync();

            var notEnrolled = await h.Service.BeginSetupAsync(h.User, "sms", StepUp("sms", "654321"), h.Token);
            var unknown = await h.Service.BeginSetupAsync(h.User, "sms", StepUp("pigeon", "123456"), h.Token);

            Assert.Equal(ResultCode.Forbidden, notEnrolled.Code);
            Assert.Equal(ResultCode.BadRequest, unknown.Code);
            Assert.Equal(0, h.Authenticator.VerifyCalls);
            Assert.Equal(0, h.Other.BeginCalls);
        }

        [Fact]
        public async Task Begin_WithoutFreshReauthentication_IsForbidden_BeforeTheCurrentCodeIsChecked() {
            await using var h = await EnabledAsync();
            h.Reauthenticated = false;

            var result = await h.Service.BeginSetupAsync(h.User, "sms", StepUp(), h.Token);

            Assert.Equal(ResultCode.Forbidden, result.Code);
            Assert.Equal("ReauthenticationRequired", result.Errors.Single().Code);
            Assert.Equal(0, h.Authenticator.VerifyCalls);
            Assert.Equal(0, h.Other.BeginCalls);
        }

        [Fact]
        public async Task Begin_ForALockedOutAccount_IsRejectedBeforeAnyCheck() {
            await using var h = await EnabledAsync();
            h.LockedOut = true;

            var result = await h.Service.BeginSetupAsync(h.User, "sms", StepUp(), h.Token);

            Assert.Equal(ResultCode.Locked, result.Code);
            Assert.Equal(0, h.Authenticator.VerifyCalls);
        }

        [Fact]
        public async Task Begin_TheAuthenticatorCannotBeAddedWhileEnabled_AndNoCodeIsConsumed() {
            await using var h = await EnabledAsync();
            h.Authenticator.Enrolled = false;
            h.Other.Enrolled = true;

            var result = await h.Service.BeginSetupAsync(h.User, "authenticator", StepUp("sms", "654321"), h.Token);

            Assert.Equal(ResultCode.Conflict, result.Code);
            Assert.Equal("TwoFactorAlreadyEnabled", result.Errors.Single().Code);
            Assert.Equal(0, h.Authenticator.BeginCalls);
            Assert.Equal(0, await h.LedgerCountAsync());
        }

        [Fact]
        public async Task Begin_ForAMethodAlreadyEnrolled_IsConflict_AndNoCodeIsConsumed() {
            await using var h = await EnabledAsync();
            h.Other.Enrolled = true;

            var result = await h.Service.BeginSetupAsync(h.User, "sms", StepUp(), h.Token);

            Assert.Equal(ResultCode.Conflict, result.Code);
            Assert.Equal("TwoFactorMethodAlreadyEnrolled", result.Errors.Single().Code);
            Assert.Equal(0, await h.LedgerCountAsync());
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public async Task Begin_ForAMethodThatCannotEnroll_IsBadRequest_AndNoCodeIsConsumed(bool twoFactorEnabled) {
            await using var h = await TwoFactorManagementHarness.CreateAsync();
            h.Enabled = twoFactorEnabled;
            h.Authenticator.Enrolled = twoFactorEnabled;
            h.Other.CanEnroll = false;

            var result = await h.Service.BeginSetupAsync(h.User, "sms", StepUp(), h.Token);

            Assert.Equal(ResultCode.BadRequest, result.Code);
            Assert.Equal("TwoFactorMethodUnavailable", result.Errors.Single().Code);
            Assert.Equal(0, h.Other.BeginCalls);
            Assert.Equal(0, await h.LedgerCountAsync());
        }

        [Fact]
        public async Task Begin_WhileTwoFactorIsOff_NeedsNoCurrentCode() {
            await using var h = await TwoFactorManagementHarness.CreateAsync();

            var result = await h.Service.BeginSetupAsync(h.User, "sms", new TwoFactorSetupModel { CurrentPassword = "password" }, h.Token);

            Assert.True(result.Succeeded);
            Assert.Equal(0, await h.LedgerCountAsync());
        }

        // ---- confirm ----

        [Fact]
        public async Task Confirm_AddsTheMethod_WithoutTouchingTheFlagOrClearingOtherMethods() {
            await using var h = await EnabledAsync();

            var result = await h.Service.ConfirmSetupAsync(h.User, "sms", "654321", h.Token);

            Assert.True(result.Succeeded);
            Assert.Equal(1, h.Other.ConfirmCalls);
            Assert.Equal(0, h.Authenticator.ClearCalls);
            Assert.Equal(0, h.Other.ClearCalls);
            Assert.Equal(1, await h.LedgerCountAsync());
            h.TwoFactor.Verify(t => t.SetTwoFactorEnabledAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<bool>()), Times.Never);
            Assert.True(h.Enabled);
        }

        [Fact]
        public async Task Confirm_WithAWrongCode_IsBadRequest_AndCountsAFailure() {
            await using var h = await EnabledAsync();

            var result = await h.Service.ConfirmSetupAsync(h.User, "sms", "000000", h.Token);

            Assert.Equal(ResultCode.BadRequest, result.Code);
            h.VerifyFailureCounted(Times.Once());
            Assert.Equal(0, await h.LedgerCountAsync());
        }

        [Fact]
        public async Task Confirm_ForAMethodAlreadyEnrolled_IsConflict_WithoutVerifyingTheCode() {
            await using var h = await EnabledAsync();
            h.Other.Enrolled = true;

            var result = await h.Service.ConfirmSetupAsync(h.User, "sms", "654321", h.Token);

            Assert.Equal(ResultCode.Conflict, result.Code);
            Assert.Equal("TwoFactorMethodAlreadyEnrolled", result.Errors.Single().Code);
            Assert.Equal(0, h.Other.ConfirmCalls);
        }

        [Fact]
        public async Task Confirm_TheAuthenticatorWhileEnabled_StaysConflict() {
            await using var h = await EnabledAsync();
            h.Authenticator.Enrolled = false;

            var result = await h.Service.ConfirmSetupAsync(h.User, "authenticator", "123456", h.Token);

            Assert.Equal(ResultCode.Conflict, result.Code);
            Assert.Equal(0, h.Authenticator.ConfirmCalls);
        }
    }
}
