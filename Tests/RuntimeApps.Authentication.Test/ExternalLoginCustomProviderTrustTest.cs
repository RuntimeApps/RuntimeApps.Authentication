using Microsoft.AspNetCore.Identity;
using Moq;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.ExternalLogin.Models;
using RuntimeApps.Authentication.Features.ExternalLogin.Services;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// What a custom provider gets from the default trust policy, by the <c>EmailTrustMode</c> it sets on its result.
    /// Uses the real <see cref="DefaultExternalLoginEmailTrustPolicy{TUser}"/>, which <c>AddExternalLoginProvider</c> registers.
    /// </summary>
    public class ExternalLoginCustomProviderTrustTest {
        private const string ProviderName = "LINKEDIN";
        private const string Subject = "linkedin-subject-1";
        private const string Email = "person@example.com";

        private readonly Mock<IExternalLoginProvider<IdentityUser>> _provider = new();
        private readonly Mock<IUserManager<IdentityUser>> _userManager = new();
        private readonly Mock<IUserLoginManager<IdentityUser>> _loginManager = new();
        private readonly Mock<IUserEmailManager<IdentityUser>> _emailManager = new();
        private readonly Mock<IUserPasswordManager<IdentityUser>> _passwordManager = new();
        private readonly UserLoginInfo _loginInfo = new(ProviderName, Subject, ProviderName);

        public ExternalLoginCustomProviderTrustTest() {
            _provider.SetupGet(p => p.Provider).Returns(ProviderName);
            _loginManager.Setup(m => m.FindByLoginAsync(ProviderName, Subject)).ReturnsAsync((IdentityUser)null);
            _emailManager.Setup(m => m.FindByEmailAsync(It.IsAny<string>())).ReturnsAsync((IdentityUser)null);
            _userManager.Setup(m => m.CreateAsync(It.IsAny<IdentityUser>())).ReturnsAsync(IdentityResult.Success);
            _loginManager.Setup(m => m.AddLoginAsync(It.IsAny<IdentityUser>(), It.IsAny<UserLoginInfo>())).ReturnsAsync(IdentityResult.Success);
            _passwordManager.Setup(m => m.RemovePasswordAsync(It.IsAny<IdentityUser>())).ReturnsAsync(IdentityResult.Success);
        }

        [Fact]
        public async Task Always_ConfirmedAccountWithSameEmail_LinksToExistingAccount() {
            var existing = new IdentityUser {
                Id = "existing",
                Email = Email,
                EmailConfirmed = true
            };
            _emailManager.Setup(m => m.FindByEmailAsync(Email)).ReturnsAsync(existing);
            SetupProvider(ExternalLoginEmailTrustMode.Always);

            var result = await CreateService().ResolveLoginAsync(ProviderName, "token", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Same(existing, result.Data);
            _loginManager.Verify(m => m.AddLoginAsync(existing, _loginInfo), Times.Once);
            _userManager.Verify(m => m.CreateAsync(It.IsAny<IdentityUser>()), Times.Never);
            _passwordManager.Verify(m => m.RemovePasswordAsync(It.IsAny<IdentityUser>()), Times.Never);
        }

        [Fact]
        public async Task Never_AccountWithSameEmailExists_CreatesNewAccountAndDoesNotTouchExisting() {
            var existing = new IdentityUser {
                Id = "existing",
                Email = Email,
                EmailConfirmed = true
            };
            _emailManager.Setup(m => m.FindByEmailAsync(Email)).ReturnsAsync(existing);
            var mapped = SetupProvider(ExternalLoginEmailTrustMode.Never);

            var result = await CreateService().ResolveLoginAsync(ProviderName, "token", TestContext.Current.CancellationToken);

            AssertNewAccountWithoutEmail(result, mapped, existing);
        }

        [Fact]
        public async Task Verified_CustomProvider_EmailIsNotTrustedSoNewAccountIsCreated() {
            var existing = new IdentityUser {
                Id = "existing",
                Email = Email,
                EmailConfirmed = true
            };
            _emailManager.Setup(m => m.FindByEmailAsync(Email)).ReturnsAsync(existing);
            var mapped = SetupProvider(ExternalLoginEmailTrustMode.Verified);

            var result = await CreateService().ResolveLoginAsync(ProviderName, "token", TestContext.Current.CancellationToken);

            AssertNewAccountWithoutEmail(result, mapped, existing);
        }

        private void AssertNewAccountWithoutEmail(Result<IdentityUser> result, IdentityUser mapped, IdentityUser existing) {
            Assert.True(result.Succeeded);
            Assert.Same(mapped, result.Data);
            Assert.NotSame(existing, result.Data);
            Assert.Null(mapped.Email);
            Assert.False(mapped.EmailConfirmed);
            Assert.Equal($"{ProviderName}_{Subject}", mapped.UserName);
            _emailManager.Verify(m => m.FindByEmailAsync(It.IsAny<string>()), Times.Never);
            _userManager.Verify(m => m.CreateAsync(mapped), Times.Once);
            _loginManager.Verify(m => m.AddLoginAsync(mapped, _loginInfo), Times.Once);
            _loginManager.Verify(m => m.AddLoginAsync(existing, It.IsAny<UserLoginInfo>()), Times.Never);
            _passwordManager.Verify(m => m.RemovePasswordAsync(It.IsAny<IdentityUser>()), Times.Never);
        }

        private IdentityUser SetupProvider(ExternalLoginEmailTrustMode mode) {
            var mapped = new IdentityUser {
                Email = Email,
                UserName = Email
            };
            _provider.Setup(p => p.ValidateAsync("token", It.IsAny<CancellationToken>()))
                .ReturnsAsync(new ExternalLoginProviderResult<IdentityUser> {
                    User = mapped,
                    LoginInfo = _loginInfo,
                    Email = Email,
                    EmailVerified = true,
                    EmailTrustMode = mode
                });
            return mapped;
        }

        private ExternalLoginService<IdentityUser, string> CreateService() =>
            new(new[] { _provider.Object },
                _userManager.Object,
                _loginManager.Object,
                _emailManager.Object,
                _passwordManager.Object,
                Mock.Of<ISignInManager<IdentityUser>>(),
                new DefaultExternalLoginEmailTrustPolicy<IdentityUser>(),
                eventPublisher: new RecordingEventPublisher());
    }
}
