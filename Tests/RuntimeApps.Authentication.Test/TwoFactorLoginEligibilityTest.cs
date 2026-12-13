using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.AccountStatus.Contracts;
using RuntimeApps.Authentication.Features.AccountStatus.Models;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Models;
using RuntimeApps.Authentication.Features.TwoFactor.Services;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// The second login step asks the registered account status policy. The rules themselves are tested in
    /// <see cref="DefaultAccountStatusPolicyTest"/>; here only the hand-over is checked.
    /// </summary>
    public class TwoFactorLoginEligibilityTest {
        private static readonly IdentityUser<int> User = new() {
            Id = 1,
            EmailConfirmed = true
        };

        private sealed class Context {
            public Mock<IAccountStatusPolicy<IdentityUser<int>>> Policy { get; } = new();

            public Context(AccountStatusResult result) =>
                Policy.Setup(p => p.EvaluateAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<AccountStatusPurpose>(), It.IsAny<CancellationToken>()))
                    .ReturnsAsync(result);

            public TwoFactorLoginService<IdentityUser<int>, int> Create() =>
                new(Mock.Of<ITwoFactorChallengeStore<int>>(), [], Options.Create(new TwoFactorOptions { Issuer = "Acme" }), TimeProvider.System,
                    Mock.Of<IUserManager<IdentityUser<int>>>(), Mock.Of<IUserLockoutManager<IdentityUser<int>>>(), Policy.Object,
                    Mock.Of<IAuthenticationSessionIssuer<IdentityUser<int>>>(), Mock.Of<IUserTwoFactorManager<IdentityUser<int>>>(),
                    new TwoFactorCodeHasher());
        }

        [Fact]
        public async Task AllowedAccount_IsEligible_AndThePolicyIsAskedForTheTwoFactorPurpose() {
            var context = new Context(AccountStatusResult.Allowed);

            Assert.True(await context.Create().IsEligibleAsync(User, TestContext.Current.CancellationToken));

            context.Policy.Verify(p => p.EvaluateAsync(User, AccountStatusPurpose.TwoFactor, It.IsAny<CancellationToken>()), Times.Once);
        }

        [Theory]
        [InlineData(AccountStatusOutcome.Temporary)]
        [InlineData(AccountStatusOutcome.Permanent)]
        public async Task DeniedAccount_IsNotEligible(AccountStatusOutcome outcome) =>
            Assert.False(await new Context(new AccountStatusResult(outcome, "reason")).Create().IsEligibleAsync(User, TestContext.Current.CancellationToken));

        [Fact]
        public async Task NullUser_IsNotEligible_AndThePolicyIsNotAsked() {
            var context = new Context(AccountStatusResult.Allowed);

            Assert.False(await context.Create().IsEligibleAsync(null, TestContext.Current.CancellationToken));

            context.Policy.Verify(p => p.EvaluateAsync(It.IsAny<IdentityUser<int>>(), It.IsAny<AccountStatusPurpose>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task CancelledToken_Throws() {
            using var cts = new CancellationTokenSource();
            await cts.CancelAsync();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new Context(AccountStatusResult.Allowed).Create().IsEligibleAsync(User, cts.Token));
        }
    }
}
