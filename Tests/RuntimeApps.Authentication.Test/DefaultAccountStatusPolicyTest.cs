using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.Features.AccountStatus.Models;
using RuntimeApps.Authentication.Features.AccountStatus.Services;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Test {
    public class DefaultAccountStatusPolicyTest {
        private sealed class Context {
            public Mock<IUserLockoutManager<IdentityUser<int>>> Lockout { get; } = new();
            public Mock<IUserLoginManager<IdentityUser<int>>> Logins { get; } = new();
            public Mock<ISignInManager<IdentityUser<int>>> SignIn { get; } = new();
            public VerificationOptions Verification { get; } = new();

            public Context() {
                Lockout.Setup(l => l.IsLockedOutAsync(It.IsAny<IdentityUser<int>>())).ReturnsAsync(false);
                Logins.Setup(l => l.GetLoginsAsync(It.IsAny<IdentityUser<int>>())).ReturnsAsync(new List<UserLoginInfo>());
                SignIn.Setup(s => s.CanSignInAsync(It.IsAny<IdentityUser<int>>())).ReturnsAsync(true);
            }

            public DefaultAccountStatusPolicy<IdentityUser<int>, int> Create() =>
                new(Lockout.Object, Logins.Object, SignIn.Object, Options.Create(Verification));

            public void WithExternalLogin() => Logins.Setup(l => l.GetLoginsAsync(It.IsAny<IdentityUser<int>>()))
                .ReturnsAsync(new List<UserLoginInfo> { new("google", "key", "Google") });
        }

        private static IdentityUser<int> Confirmed() => new() {
            Id = 1,
            EmailConfirmed = true
        };
        private static IdentityUser<int> Unconfirmed() => new() {
            Id = 1,
            EmailConfirmed = false
        };
        private static CancellationToken Token => TestContext.Current.CancellationToken;

        public static TheoryData<AccountStatusPurpose> AllPurposes => new(Enum.GetValues<AccountStatusPurpose>());

        [Theory]
        [MemberData(nameof(AllPurposes))]
        public async Task ConfirmedUnlockedUser_IsAllowed_ForEveryPurpose(AccountStatusPurpose purpose) {
            var context = new Context();

            var result = await context.Create().EvaluateAsync(Confirmed(), purpose, Token);

            Assert.Equal(AccountStatusOutcome.Allowed, result.Outcome);
            Assert.True(result.IsAllowed);
            // A confirmed account needs no external login lookup.
            context.Logins.Verify(l => l.GetLoginsAsync(It.IsAny<IdentityUser<int>>()), Times.Never);
        }

        [Theory]
        [MemberData(nameof(AllPurposes))]
        public async Task NullUser_IsPermanentlyDenied(AccountStatusPurpose purpose) {
            var result = await new Context().Create().EvaluateAsync(null, purpose, Token);

            Assert.Equal(AccountStatusOutcome.Permanent, result.Outcome);
            Assert.False(result.IsAllowed);
        }

        [Theory]
        [MemberData(nameof(AllPurposes))]
        public async Task LockedOutUser_IsTemporarilyDenied_AndNothingElseIsConsulted(AccountStatusPurpose purpose) {
            var context = new Context();
            context.Lockout.Setup(l => l.IsLockedOutAsync(It.IsAny<IdentityUser<int>>())).ReturnsAsync(true);

            var result = await context.Create().EvaluateAsync(Confirmed(), purpose, Token);

            Assert.Equal(AccountStatusOutcome.Temporary, result.Outcome);
            Assert.False(string.IsNullOrEmpty(result.Reason));
            context.Logins.Verify(l => l.GetLoginsAsync(It.IsAny<IdentityUser<int>>()), Times.Never);
            context.SignIn.Verify(s => s.CanSignInAsync(It.IsAny<IdentityUser<int>>()), Times.Never);
        }

        [Theory]
        [InlineData(AccountStatusPurpose.PasswordLogin)]
        [InlineData(AccountStatusPurpose.TwoFactor)]
        [InlineData(AccountStatusPurpose.Refresh)]
        [InlineData(AccountStatusPurpose.SessionValidation)]
        public async Task UnconfirmedUserWithoutExternalLogin_IsPermanentlyDenied(AccountStatusPurpose purpose) {
            var result = await new Context().Create().EvaluateAsync(Unconfirmed(), purpose, Token);

            Assert.Equal(AccountStatusOutcome.Permanent, result.Outcome);
        }

        [Fact]
        public async Task UnconfirmedUser_SigningInThroughAProvider_IsNotBlockedByTheEmailRule() {
            // Registered by email, never confirmed, then signed in with a provider: the external-login email gate decides.
            var context = new Context();

            var result = await context.Create().EvaluateAsync(Unconfirmed(), AccountStatusPurpose.ExternalLogin, Token);

            Assert.True(result.IsAllowed);
            context.SignIn.Verify(s => s.CanSignInAsync(It.IsAny<IdentityUser<int>>()), Times.Never);
        }

        [Fact]
        public async Task UnconfirmedUser_SigningInThroughAProvider_IsAllowedEvenWhenVerificationIsRequired() {
            var context = new Context();
            context.Verification.RequireEmailVerificationForExternalLogins = true;

            var result = await context.Create().EvaluateAsync(Unconfirmed(), AccountStatusPurpose.ExternalLogin, Token);

            Assert.True(result.IsAllowed);
        }

        [Fact]
        public async Task LockedOutUnconfirmedUser_IsStillDeniedOnExternalLogin() {
            var context = new Context();
            context.Lockout.Setup(l => l.IsLockedOutAsync(It.IsAny<IdentityUser<int>>())).ReturnsAsync(true);

            var result = await context.Create().EvaluateAsync(Unconfirmed(), AccountStatusPurpose.ExternalLogin, Token);

            Assert.Equal(AccountStatusOutcome.Temporary, result.Outcome);
        }

        [Fact]
        public async Task UnconfirmedUserWithExternalLogin_IsAllowedUnlessVerificationIsRequired() {
            var context = new Context();
            context.WithExternalLogin();
            Assert.True((await context.Create().EvaluateAsync(Unconfirmed(), AccountStatusPurpose.Refresh, Token)).IsAllowed);

            context.Verification.RequireEmailVerificationForExternalLogins = true;
            var denied = await context.Create().EvaluateAsync(Unconfirmed(), AccountStatusPurpose.Refresh, Token);

            Assert.Equal(AccountStatusOutcome.Permanent, denied.Outcome);
        }

        [Theory]
        [MemberData(nameof(AllPurposes))]
        public async Task ConfirmedUserRejectedBySignInManager_IsPermanentlyDenied(AccountStatusPurpose purpose) {
            var context = new Context();
            context.SignIn.Setup(s => s.CanSignInAsync(It.IsAny<IdentityUser<int>>())).ReturnsAsync(false);

            var result = await context.Create().EvaluateAsync(Confirmed(), purpose, Token);

            Assert.Equal(AccountStatusOutcome.Permanent, result.Outcome);
            Assert.False(string.IsNullOrEmpty(result.Reason));
        }

        [Fact]
        public void DefaultResult_FailsClosed() {
            Assert.Equal(AccountStatusOutcome.Permanent, default(AccountStatusResult).Outcome);
            Assert.False(default(AccountStatusResult).IsAllowed);
        }

        [Theory]
        [MemberData(nameof(AllPurposes))]
        public async Task CancelledToken_Throws(AccountStatusPurpose purpose) {
            using var cts = new CancellationTokenSource();
            await cts.CancelAsync();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new Context().Create().EvaluateAsync(Confirmed(), purpose, cts.Token));
        }
    }
}
