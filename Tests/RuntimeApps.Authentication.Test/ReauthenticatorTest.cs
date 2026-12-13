using Microsoft.AspNetCore.Identity;
using Moq;
using RuntimeApps.Authentication.Features.Reauthentication.Models;
using RuntimeApps.Authentication.Features.Reauthentication.Services;
using RuntimeApps.Authentication.Features.TwoFactor.Models;
using RuntimeApps.Authentication.Features.TwoFactor.Services;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Test {
    /// <summary>The shared re-authentication, and its two-factor flavor staying the same thing.</summary>
    public class ReauthenticatorTest {
        private readonly IdentityUser _user = new() { UserName = "alice" };
        private readonly Mock<IUserLockoutManager<IdentityUser>> _lockout = new();
        private readonly Mock<IUserPasswordManager<IdentityUser>> _passwords = new();
        private readonly Mock<ISignInManager<IdentityUser>> _signIn = new();
        private readonly Mock<IUserLoginManager<IdentityUser>> _logins = new();

        public ReauthenticatorTest() {
            _passwords.Setup(p => p.HasPasswordAsync(_user)).ReturnsAsync(true);
            _signIn.Setup(s => s.CheckPasswordSignInAsync(_user, "right", true)).ReturnsAsync(SignInResult.Success);
            _signIn.Setup(s => s.CheckPasswordSignInAsync(_user, "wrong", true)).ReturnsAsync(SignInResult.Failed);
        }

        private Reauthenticator<IdentityUser> Shared() =>
            new(_lockout.Object, _passwords.Object, _signIn.Object, _logins.Object, []);

        [Fact]
        public async Task APlainReauthenticationModel_IsCheckedLikeThePassword() {
            Assert.True(await Shared().IsReauthenticatedAsync(_user, new ReauthenticationModel { CurrentPassword = "right" }, TestContext.Current.CancellationToken));
            Assert.False(await Shared().IsReauthenticatedAsync(_user, new ReauthenticationModel { CurrentPassword = "wrong" }, TestContext.Current.CancellationToken));
            Assert.False(await Shared().IsReauthenticatedAsync(_user, null, TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task ALockedOutAccount_NeverPasses() {
            _lockout.Setup(l => l.IsLockedOutAsync(_user)).ReturnsAsync(true);

            Assert.False(await Shared().IsReauthenticatedAsync(_user, new ReauthenticationModel { CurrentPassword = "right" }, TestContext.Current.CancellationToken));

            _signIn.Verify(s => s.CheckPasswordSignInAsync(It.IsAny<IdentityUser>(), It.IsAny<string>(), It.IsAny<bool>()), Times.Never);
        }

        [Fact]
        public async Task TheTwoFactorReauthenticator_IsTheSharedOneAndAcceptsBothModels() {
            var twoFactor = new TwoFactorReauthenticator<IdentityUser>(_lockout.Object, _passwords.Object, _signIn.Object, _logins.Object, []);

            Assert.IsAssignableFrom<Reauthenticator<IdentityUser>>(twoFactor);
            Assert.True(await twoFactor.IsReauthenticatedAsync(_user, new TwoFactorReauthenticationModel { CurrentPassword = "right" }, TestContext.Current.CancellationToken));
            Assert.True(await twoFactor.IsReauthenticatedAsync(_user, new ReauthenticationModel { CurrentPassword = "right" }, TestContext.Current.CancellationToken));
        }

        [Fact]
        public void TheTwoFactorModels_AreReauthenticationModels() {
            Assert.IsAssignableFrom<ReauthenticationModel>(new TwoFactorReauthenticationModel());
            Assert.IsAssignableFrom<ReauthenticationModel>(new TwoFactorSetupModel());
            Assert.IsAssignableFrom<ReauthenticationModel>(new TwoFactorDisableModel());
        }
    }
}
