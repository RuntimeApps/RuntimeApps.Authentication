using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.Account.Services;
using RuntimeApps.Authentication.Features.AccountStatus.Contracts;
using RuntimeApps.Authentication.Features.AccountStatus.Models;
using RuntimeApps.Authentication.Features.AccountStatus.Services;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Models;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;

namespace RuntimeApps.Authentication.Test {
    /// <summary>Password and external login consult the account status policy before any session or second step starts.</summary>
    public class UserAccountServiceAccountStatusTest {
        private static readonly DateTimeOffset Expires = new(2026, 1, 1, 9, 5, 0, TimeSpan.Zero);

        private readonly IdentityUser _user = new() {
            UserName = "alice",
            Email = "alice@example.com",
            EmailConfirmed = true
        };
        private readonly Mock<IUserManager<IdentityUser>> _users = new();
        private readonly Mock<ISignInManager<IdentityUser>> _signIn = new();
        private readonly Mock<IExternalLoginService<IdentityUser>> _external = new();
        private readonly Mock<IAuthenticationSessionIssuer<IdentityUser>> _issuer = new();
        private readonly Mock<ITwoFactorLoginService<IdentityUser>> _twoFactor = new();

        public UserAccountServiceAccountStatusTest() {
            _users.Setup(m => m.FindByNameAsync(_user.UserName)).ReturnsAsync(_user);
            _signIn.Setup(m => m.PasswordSignInAsync(_user, "password", false, true)).ReturnsAsync(SignInResult.Success);
            _signIn.Setup(m => m.PasswordSignInAsync(_user, "wrong", false, true)).ReturnsAsync(SignInResult.Failed);
            _external.Setup(e => e.ResolveLoginAsync("Google", "token", It.IsAny<CancellationToken>())).ReturnsAsync(new Result<IdentityUser>(_user));
            _issuer.Setup(i => i.IssueAsync(_user, It.IsAny<CancellationToken>())).ReturnsAsync(new Token { AuthenticationToken = "access-token" });
        }

        private static Mock<IAccountStatusPolicy<IdentityUser>> PolicyReturning(AccountStatusResult result) {
            var policy = new Mock<IAccountStatusPolicy<IdentityUser>>();
            policy.Setup(p => p.EvaluateAsync(It.IsAny<IdentityUser>(), It.IsAny<AccountStatusPurpose>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(result);
            return policy;
        }

        private UserAccountService<IdentityUser, string> Service(IAccountStatusPolicy<IdentityUser> policy,
                                                                 ITwoFactorLoginService<IdentityUser> twoFactor = null,
                                                                 VerificationOptions verification = null,
                                                                 IVerificationWorkflowService<IdentityUser, string> workflow = null) =>
            new(_users.Object, _signIn.Object, Array.Empty<IExternalLoginProvider<IdentityUser>>(),
                Mock.Of<IAuthenticationHandlerProvider>(), Mock.Of<IHttpContextAccessor>(),
                Mock.Of<IUserClaimsPrincipalFactory<IdentityUser>>(), Mock.Of<IAuthenticationSchemeProvider>(),
                verificationOptions: verification == null ? null : Options.Create(verification), verificationWorkflow: workflow,
                sessionIssuer: _issuer.Object, externalLoginService: _external.Object, twoFactorLogin: twoFactor,
                accountStatusPolicy: policy);

        private void VerifyNoSession() =>
            _issuer.Verify(i => i.IssueAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()), Times.Never);

        // ---- password login ----

        [Theory]
        [InlineData(AccountStatusOutcome.Temporary)]
        [InlineData(AccountStatusOutcome.Permanent)]
        public async Task PasswordLogin_DeniedAccount_AnswersLikeAWrongPassword_AndIssuesNoSession(AccountStatusOutcome outcome) {
            var policy = PolicyReturning(new AccountStatusResult(outcome, "internal-reason"));
            var service = Service(policy.Object);

            var denied = await service.LoginAsync(_user.UserName, "password", TestContext.Current.CancellationToken);
            var wrongPassword = await service.LoginAsync(_user.UserName, "wrong", TestContext.Current.CancellationToken);

            Assert.False(denied.Succeeded);
            Assert.Null(denied.Meta);
            Assert.Equal(wrongPassword.Code, denied.Code);
            var deniedError = Assert.Single(denied.Errors);
            var wrongError = Assert.Single(wrongPassword.Errors);
            Assert.Equal(wrongError.Code, deniedError.Code);
            Assert.Equal(wrongError.Description, deniedError.Description);
            Assert.DoesNotContain("internal-reason", deniedError.Description);
            VerifyNoSession();
        }

        [Fact]
        public async Task PasswordLogin_DeniedAccountWithTwoFactor_NeverStartsAChallenge() {
            _signIn.Setup(m => m.PasswordSignInAsync(_user, "password", false, true)).ReturnsAsync(SignInResult.TwoFactorRequired);
            var policy = PolicyReturning(AccountStatusResult.Permanent("disabled"));

            var result = await Service(policy.Object, _twoFactor.Object).LoginAsync(_user.UserName, "password", TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.BadRequest, result.Code);
            Assert.Equal("AuthenticationFailed", Assert.Single(result.Errors).Code);
            _twoFactor.Verify(s => s.BeginAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()), Times.Never);
            VerifyNoSession();
        }

        [Fact]
        public async Task PasswordLogin_AllowedAccount_IssuesASession_AfterTheCorrectPurposeWasEvaluated() {
            var policy = PolicyReturning(AccountStatusResult.Allowed);

            var result = await Service(policy.Object).LoginAsync(_user.UserName, "password", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal("access-token", result.Meta.AuthenticationToken);
            policy.Verify(p => p.EvaluateAsync(_user, AccountStatusPurpose.PasswordLogin, It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task PasswordLogin_AllowedAccountWithTwoFactor_StillStartsTheChallenge() {
            _signIn.Setup(m => m.PasswordSignInAsync(_user, "password", false, true)).ReturnsAsync(SignInResult.TwoFactorRequired);
            _twoFactor.Setup(s => s.BeginAsync(_user, It.IsAny<CancellationToken>()))
                .ReturnsAsync(TwoFactorLoginStart.Required("handle-1", Expires, []));
            var policy = PolicyReturning(AccountStatusResult.Allowed);

            var result = await Service(policy.Object, _twoFactor.Object).LoginAsync(_user.UserName, "password", TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.Accepted, result.Code);
            Assert.Equal("handle-1", result.Meta.TwoFactorChallenge);
            VerifyNoSession();
        }

        [Fact]
        public async Task PasswordLogin_WrongPassword_DoesNotConsultThePolicy() {
            var policy = PolicyReturning(AccountStatusResult.Allowed);

            var result = await Service(policy.Object).LoginAsync(_user.UserName, "wrong", TestContext.Current.CancellationToken);

            Assert.False(result.Succeeded);
            policy.Verify(p => p.EvaluateAsync(It.IsAny<IdentityUser>(), It.IsAny<AccountStatusPurpose>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task PasswordLogin_WithoutAPolicy_BehaviorIsUnchanged() {
            var result = await Service(null).LoginAsync(_user.UserName, "password", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal("access-token", result.Meta.AuthenticationToken);
        }

        // ---- external login ----

        [Theory]
        [InlineData(AccountStatusOutcome.Temporary)]
        [InlineData(AccountStatusOutcome.Permanent)]
        public async Task ExternalLogin_DeniedAccount_AnswersLikeAnyOtherExternalFailure_AndStartsNothing(AccountStatusOutcome outcome) {
            _external.Setup(e => e.ResolveLoginAsync("Google", "bad", It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result<IdentityUser>(ResultCode.BadRequest, Result.CreateErrors("x", "y")));
            var policy = PolicyReturning(new AccountStatusResult(outcome, "internal-reason"));
            var service = Service(policy.Object, _twoFactor.Object);

            var denied = await service.ExternalLoginAsync("Google", "token", TestContext.Current.CancellationToken);
            var failed = await service.ExternalLoginAsync("Google", "bad", TestContext.Current.CancellationToken);

            Assert.False(denied.Succeeded);
            Assert.Null(denied.Meta);
            Assert.Equal(failed.Code, denied.Code);
            var deniedError = Assert.Single(denied.Errors);
            var failedError = Assert.Single(failed.Errors);
            Assert.Equal(failedError.Code, deniedError.Code);
            Assert.Equal(failedError.Description, deniedError.Description);
            Assert.DoesNotContain("internal-reason", deniedError.Description);
            _twoFactor.Verify(s => s.BeginExternalAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()), Times.Never);
            VerifyNoSession();
        }

        [Fact]
        public async Task ExternalLogin_AllowedAccount_IssuesASession_AfterTheCorrectPurposeWasEvaluated() {
            var policy = PolicyReturning(AccountStatusResult.Allowed);

            var result = await Service(policy.Object).ExternalLoginAsync("Google", "token", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal("access-token", result.Meta.AuthenticationToken);
            policy.Verify(p => p.EvaluateAsync(_user, AccountStatusPurpose.ExternalLogin, It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task ExternalLogin_ProviderFailure_DoesNotConsultThePolicy() {
            _external.Setup(e => e.ResolveLoginAsync("Google", "bad", It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result<IdentityUser>(ResultCode.BadRequest, Result.CreateErrors("x", "y")));
            var policy = PolicyReturning(AccountStatusResult.Allowed);

            await Service(policy.Object).ExternalLoginAsync("Google", "bad", TestContext.Current.CancellationToken);

            policy.Verify(p => p.EvaluateAsync(It.IsAny<IdentityUser>(), It.IsAny<AccountStatusPurpose>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task ExternalLogin_WithoutAPolicy_BehaviorIsUnchanged() {
            var result = await Service(null).ExternalLoginAsync("Google", "token", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
        }

        /// <summary>
        /// Registered by email, never confirmed, then signed in with a provider. The default policy must not block that, even
        /// though <c>CanSignIn</c> refuses unconfirmed accounts, so the user can still reach the external-login email gate.
        /// </summary>
        [Fact]
        public async Task ExternalLogin_UnconfirmedEmailUser_IsNotBlockedByTheDefaultPolicy() {
            _user.EmailConfirmed = false;
            _signIn.Setup(m => m.CanSignInAsync(It.IsAny<IdentityUser>())).ReturnsAsync(false);
            var policy = DefaultPolicy(new VerificationOptions());

            var result = await Service(policy).ExternalLoginAsync("Google", "token", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal("access-token", result.Meta.AuthenticationToken);
        }

        [Fact]
        public async Task ExternalLogin_UnconfirmedEmailUser_ReachesTheEmailGate_WhenVerificationIsRequired() {
            _user.EmailConfirmed = false;
            _signIn.Setup(m => m.CanSignInAsync(It.IsAny<IdentityUser>())).ReturnsAsync(false);
            var verification = new VerificationOptions { RequireEmailVerificationForExternalLogins = true };
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            workflow.Setup(w => w.StartAsync(_user, VerificationPurpose.Registration, VerificationChannel.Email, _user.Email, null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Success("verification-handle", Expires));

            var result = await Service(DefaultPolicy(verification), null, verification, workflow.Object)
                .ExternalLoginAsync("Google", "token", TestContext.Current.CancellationToken);

            Assert.True(result.Meta.VerificationRequired);
            Assert.Equal("verification-handle", result.Meta.VerificationHandle);
            VerifyNoSession();
        }

        [Fact]
        public async Task ExternalLogin_LockedOutUser_IsRefusedByTheDefaultPolicy() {
            var lockout = new Mock<IUserLockoutManager<IdentityUser>>();
            lockout.Setup(l => l.IsLockedOutAsync(It.IsAny<IdentityUser>())).ReturnsAsync(true);
            var policy = new DefaultAccountStatusPolicy<IdentityUser, string>(
                lockout.Object, Mock.Of<IUserLoginManager<IdentityUser>>(), _signIn.Object, Options.Create(new VerificationOptions()));

            var result = await Service(policy).ExternalLoginAsync("Google", "token", TestContext.Current.CancellationToken);

            Assert.False(result.Succeeded);
            Assert.Equal("ExternalAuthenticationFailed", Assert.Single(result.Errors).Code);
            VerifyNoSession();
        }

        // ---- registration completion ----

        [Theory]
        [InlineData(AccountStatusOutcome.Temporary)]
        [InlineData(AccountStatusOutcome.Permanent)]
        public async Task CompleteRegistration_DeniedAccount_AnswersLikeAWrongCode_AndIssuesNoSession(AccountStatusOutcome outcome) {
            var policy = PolicyReturning(new AccountStatusResult(outcome, "internal-reason"));

            var result = await Service(policy.Object).CompleteRegistrationAsync(_user, TestContext.Current.CancellationToken);

            Assert.False(result.Succeeded);
            Assert.Null(result.Meta);
            Assert.Equal(ResultCode.BadRequest, result.Code);
            var error = Assert.Single(result.Errors);
            Assert.Equal("InvalidVerificationCode", error.Code);
            Assert.DoesNotContain("internal-reason", error.Description);
            policy.Verify(p => p.EvaluateAsync(_user, AccountStatusPurpose.RegistrationCompletion, It.IsAny<CancellationToken>()), Times.Once);
            VerifyNoSession();
        }

        [Fact]
        public async Task CompleteRegistration_AllowedAccount_IssuesASession() {
            var policy = PolicyReturning(AccountStatusResult.Allowed);

            var result = await Service(policy.Object).CompleteRegistrationAsync(_user, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal("access-token", result.Meta.AuthenticationToken);
            policy.Verify(p => p.EvaluateAsync(_user, AccountStatusPurpose.RegistrationCompletion, It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task CompleteRegistration_UnconfirmedAccount_IsRejectedWithoutAskingThePolicy() {
            var policy = PolicyReturning(AccountStatusResult.Allowed);
            var unconfirmed = new IdentityUser {
                UserName = "bob",
                EmailConfirmed = false
            };

            var result = await Service(policy.Object).CompleteRegistrationAsync(unconfirmed, TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.Forbidden, result.Code);
            policy.Verify(p => p.EvaluateAsync(It.IsAny<IdentityUser>(), It.IsAny<AccountStatusPurpose>(), It.IsAny<CancellationToken>()), Times.Never);
            VerifyNoSession();
        }

        [Fact]
        public async Task CompleteRegistration_WithoutAPolicy_BehaviorIsUnchanged() {
            var result = await Service(null).CompleteRegistrationAsync(_user, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal("access-token", result.Meta.AuthenticationToken);
        }

        [Fact]
        public async Task CompleteRegistration_LockedOutUser_IsRefusedByTheDefaultPolicy() {
            var lockout = new Mock<IUserLockoutManager<IdentityUser>>();
            lockout.Setup(l => l.IsLockedOutAsync(It.IsAny<IdentityUser>())).ReturnsAsync(true);
            var policy = new DefaultAccountStatusPolicy<IdentityUser, string>(
                lockout.Object, Mock.Of<IUserLoginManager<IdentityUser>>(), _signIn.Object, Options.Create(new VerificationOptions()));

            var result = await Service(policy).CompleteRegistrationAsync(_user, TestContext.Current.CancellationToken);

            Assert.Equal("InvalidVerificationCode", Assert.Single(result.Errors).Code);
            VerifyNoSession();
        }

        [Fact]
        public async Task CompleteRegistration_FreshlyConfirmedUser_IsAllowedByTheDefaultPolicy() {
            _signIn.Setup(m => m.CanSignInAsync(_user)).ReturnsAsync(true);

            var result = await Service(DefaultPolicy(new VerificationOptions())).CompleteRegistrationAsync(_user, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
        }

        private DefaultAccountStatusPolicy<IdentityUser, string> DefaultPolicy(VerificationOptions verification) {
            var lockout = new Mock<IUserLockoutManager<IdentityUser>>();
            lockout.Setup(l => l.IsLockedOutAsync(It.IsAny<IdentityUser>())).ReturnsAsync(false);
            var logins = new Mock<IUserLoginManager<IdentityUser>>();
            logins.Setup(l => l.GetLoginsAsync(It.IsAny<IdentityUser>())).ReturnsAsync(new List<UserLoginInfo>());
            return new DefaultAccountStatusPolicy<IdentityUser, string>(lockout.Object, logins.Object, _signIn.Object, Options.Create(verification));
        }
    }
}
