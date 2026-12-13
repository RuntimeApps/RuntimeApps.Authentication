using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Moq;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.Account.Services;
using RuntimeApps.Authentication.Features.AccountStatus.Contracts;
using RuntimeApps.Authentication.Features.AccountStatus.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// The events <see cref="UserAccountService{TUser,TKey}"/> publishes for password and external login: the right event and
    /// reason for each outcome, an unchanged response, and no secret in any payload.
    /// </summary>
    public class AuthenticationEventLoginFlowTest {
        private const string Password = "S3cret-Passw0rd!";
        private const string AccessToken = "access-token-VALUE";
        private const string RefreshToken = "refresh-token-VALUE";

        private readonly IdentityUser _user = new() {
            UserName = "alice",
            Email = "alice@example.com",
            EmailConfirmed = true
        };
        private readonly Mock<IUserManager<IdentityUser>> _users = new();
        private readonly Mock<ISignInManager<IdentityUser>> _signIn = new();
        private readonly Mock<IAuthenticationSessionIssuer<IdentityUser>> _issuer = new();
        private readonly Mock<IExternalLoginService<IdentityUser>> _external = new();
        private readonly RecordingEventPublisher _events = new();
        private readonly AuthenticationSessionContext _context = new();
        private readonly Guid _sessionId = Guid.NewGuid();

        public AuthenticationEventLoginFlowTest() {
            _users.Setup(m => m.FindByNameAsync(_user.UserName)).ReturnsAsync(_user);
            _users.Setup(m => m.FindByNameAsync("nobody")).ReturnsAsync((IdentityUser)null);
            _signIn.Setup(m => m.PasswordSignInAsync(_user, Password, false, true)).ReturnsAsync(SignInResult.Success);
            _signIn.Setup(m => m.PasswordSignInAsync(_user, "wrong", false, true)).ReturnsAsync(SignInResult.Failed);
            _issuer.Setup(i => i.IssueAsync(_user, It.IsAny<CancellationToken>())).ReturnsAsync(
                new Token {
                    AuthenticationToken = AccessToken,
                    RefreshToken = RefreshToken,
                    SessionId = _sessionId
                });
        }

        private UserAccountService<IdentityUser, string> Service(IAccountStatusPolicy<IdentityUser> policy = null, ITwoFactorLoginService<IdentityUser> twoFactor = null, IEnumerable<IExternalLoginProvider<IdentityUser>> providers = null) =>
            new(_users.Object, _signIn.Object, providers ?? Array.Empty<IExternalLoginProvider<IdentityUser>>(),
                Mock.Of<IAuthenticationHandlerProvider>(), Mock.Of<IHttpContextAccessor>(),
                Mock.Of<IUserClaimsPrincipalFactory<IdentityUser>>(), Mock.Of<IAuthenticationSchemeProvider>(),
                sessionIssuer: _issuer.Object, externalLoginService: _external.Object, twoFactorLogin: twoFactor,
                accountStatusPolicy: policy, eventPublisher: _events, sessionContext: _context);

        private static Mock<IAccountStatusPolicy<IdentityUser>> PolicyReturning(AccountStatusResult result) {
            var policy = new Mock<IAccountStatusPolicy<IdentityUser>>();
            policy.Setup(p => p.EvaluateAsync(It.IsAny<IdentityUser>(), It.IsAny<AccountStatusPurpose>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(result);
            return policy;
        }

        private static IExternalLoginProvider<IdentityUser> Provider(string name) {
            var provider = new Mock<IExternalLoginProvider<IdentityUser>>();
            provider.SetupGet(p => p.Provider).Returns(name);
            return provider.Object;
        }

        private static string[] ErrorCodes(Result result) => result.Errors.Select(error => error.Code).ToArray();

        [Fact]
        public async Task PasswordLogin_Success_PublishesLoginSucceededWithTheSessionAndSubject() {
            var result = await Service().LoginAsync(_user.UserName, Password, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal(AccessToken, result.Meta.AuthenticationToken);
            var published = _events.Only<LoginSucceeded>();
            Assert.Equal(AuthenticationMethod.Password, published.Method);
            Assert.Equal(_sessionId, published.SessionId);
            Assert.Equal(_user.Id, published.SubjectUserId);
            Assert.Null(published.Provider);
            Assert.Equal(AuthenticationEventOutcome.Success, published.Outcome);
        }

        [Fact]
        public async Task PasswordLogin_CookieMode_TakesTheSessionIdFromTheIssuerContext() {
            // Cookie mode returns no token, so the issuer reports the session through the scoped context.
            _issuer.Setup(i => i.IssueAsync(_user, It.IsAny<CancellationToken>()))
                .Callback(() => typeof(AuthenticationSessionContext).GetProperty(nameof(AuthenticationSessionContext.SessionId))
                    .GetSetMethod(nonPublic: true).Invoke(_context, new object[] { _sessionId }))
                .ReturnsAsync((Token)null);

            var result = await Service().LoginAsync(_user.UserName, Password, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Null(result.Meta);
            Assert.Equal(_sessionId, _events.Only<LoginSucceeded>().SessionId);
        }

        [Fact]
        public async Task PasswordLogin_UnknownUser_PublishesUnknownUserWithoutSubject_AndAnswersLikeAWrongPassword() {
            var service = Service();

            var unknown = await service.LoginAsync("nobody", Password, TestContext.Current.CancellationToken);
            var wrong = await service.LoginAsync(_user.UserName, "wrong", TestContext.Current.CancellationToken);

            // The client cannot tell the two apart; only the audit record can.
            Assert.Equal(wrong.Code, unknown.Code);
            Assert.Equal(ErrorCodes(wrong), ErrorCodes(unknown));
            Assert.Equal(["AuthenticationFailed"], ErrorCodes(unknown));
            var failures = _events.Events.Cast<LoginFailed>().ToArray();
            Assert.Equal(LoginFailureReasons.UnknownUser, failures[0].Reason);
            Assert.Null(failures[0].SubjectUserId);
            Assert.Equal(LoginFailureReasons.InvalidCredentials, failures[1].Reason);
            Assert.Equal(_user.Id, failures[1].SubjectUserId);
            Assert.All(failures, failure => Assert.Equal(AuthenticationEventOutcome.Failure, failure.Outcome));
            // The submitted user name and the wrong password are never recorded.
            Assert.DoesNotContain("nobody", _events.Serialized());
            Assert.DoesNotContain("wrong", _events.Serialized());
        }

        [Fact]
        public async Task PasswordLogin_UnconfirmedEmail_PublishesEmailNotConfirmed() {
            _user.EmailConfirmed = false;

            var result = await Service().LoginAsync(_user.UserName, Password, TestContext.Current.CancellationToken);

            Assert.Equal(["AuthenticationFailed"], ErrorCodes(result));
            Assert.Equal(LoginFailureReasons.EmailNotConfirmed, _events.Only<LoginFailed>().Reason);
            _issuer.Verify(i => i.IssueAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task PasswordLogin_LockedOut_PublishesLockedOut() {
            _signIn.Setup(m => m.PasswordSignInAsync(_user, "locked", false, true)).ReturnsAsync(SignInResult.LockedOut);

            var result = await Service().LoginAsync(_user.UserName, "locked", TestContext.Current.CancellationToken);

            Assert.Equal(["AuthenticationFailed"], ErrorCodes(result));
            Assert.Equal(LoginFailureReasons.LockedOut, _events.Only<LoginFailed>().Reason);
        }

        [Fact]
        public async Task PasswordLogin_DeniedByPolicy_PublishesAccountDeniedWithTheStatusReason_ButTheResponseDoesNotShowIt() {
            var policy = PolicyReturning(AccountStatusResult.Permanent("disabled-by-admin"));

            var result = await Service(policy.Object).LoginAsync(_user.UserName, Password, TestContext.Current.CancellationToken);

            Assert.Equal(["AuthenticationFailed"], ErrorCodes(result));
            Assert.DoesNotContain("disabled-by-admin", string.Concat(result.Errors.Select(error => error.Description)));
            var published = _events.Only<LoginFailed>();
            Assert.Equal(LoginFailureReasons.AccountDenied, published.Reason);
            Assert.Equal("disabled-by-admin", published.StatusReason);
            Assert.Equal(_user.Id, published.SubjectUserId);
            _issuer.Verify(i => i.IssueAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task PasswordLogin_SecondStepRequired_PublishesNothingYet() {
            _signIn.Setup(m => m.PasswordSignInAsync(_user, Password, false, true)).ReturnsAsync(SignInResult.TwoFactorRequired);
            var twoFactor = new Mock<ITwoFactorLoginService<IdentityUser>>();
            twoFactor.Setup(s => s.BeginAsync(_user, It.IsAny<CancellationToken>()))
                .ReturnsAsync(TwoFactorLoginStart.Required("challenge-handle-VALUE", DateTimeOffset.UtcNow.AddMinutes(5), []));

            var result = await Service(twoFactor: twoFactor.Object).LoginAsync(_user.UserName, Password, TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.Accepted, result.Code);
            Assert.Empty(_events.Events);
        }

        [Fact]
        public async Task PasswordLogin_PayloadsNeverContainPasswordsOrTokens() {
            var service = Service();
            await service.LoginAsync(_user.UserName, Password, TestContext.Current.CancellationToken);
            await service.LoginAsync(_user.UserName, "wrong", TestContext.Current.CancellationToken);
            await service.LoginAsync("nobody", Password, TestContext.Current.CancellationToken);

            var serialized = _events.Serialized();
            Assert.Equal(3, _events.Events.Count);
            foreach(var secret in new[] { Password, "wrong", AccessToken, RefreshToken, "nobody", _user.Email })
                Assert.DoesNotContain(secret, serialized);
        }

        [Fact]
        public async Task ExternalLogin_Success_PublishesTheRegisteredProviderName() {
            _external.Setup(e => e.ResolveLoginAsync("google", "provider-token-VALUE", It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result<IdentityUser>(_user));
            var service = Service(providers: [Provider("Google")]);

            var result = await service.ExternalLoginAsync("google", "provider-token-VALUE", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            var published = _events.Only<LoginSucceeded>();
            Assert.Equal(AuthenticationMethod.ExternalProvider, published.Method);
            // The registered spelling, not the request's.
            Assert.Equal("Google", published.Provider);
            Assert.Equal(_user.Id, published.SubjectUserId);
            Assert.DoesNotContain("provider-token-VALUE", _events.Serialized());
        }

        [Fact]
        public async Task ExternalLogin_Rejected_NeverRecordsAProviderNameTheApplicationDidNotRegister() {
            _external.Setup(e => e.ResolveLoginAsync("attacker-chosen-name", "provider-token-VALUE", It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result<IdentityUser>(ResultCode.BadRequest, Result.CreateErrors("ExternalAuthenticationFailed", "x")));
            var service = Service(providers: [Provider("Google")]);

            var result = await service.ExternalLoginAsync("attacker-chosen-name", "provider-token-VALUE", TestContext.Current.CancellationToken);

            Assert.Equal(["ExternalAuthenticationFailed"], ErrorCodes(result));
            var published = _events.Only<LoginFailed>();
            Assert.Equal(AuthenticationMethod.ExternalProvider, published.Method);
            Assert.Equal(LoginFailureReasons.ExternalLoginRejected, published.Reason);
            Assert.Null(published.Provider);
            Assert.Null(published.SubjectUserId);
            Assert.DoesNotContain("attacker-chosen-name", _events.Serialized());
            Assert.DoesNotContain("provider-token-VALUE", _events.Serialized());
        }

        [Fact]
        public async Task ExternalLogin_DeniedByPolicy_PublishesAccountDenied() {
            _external.Setup(e => e.ResolveLoginAsync("Google", "token", It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result<IdentityUser>(_user));
            var policy = PolicyReturning(AccountStatusResult.Temporary("locked"));

            var result = await Service(policy.Object, providers: [Provider("Google")])
                .ExternalLoginAsync("Google", "token", TestContext.Current.CancellationToken);

            Assert.Equal(["ExternalAuthenticationFailed"], ErrorCodes(result));
            var published = _events.Only<LoginFailed>();
            Assert.Equal(LoginFailureReasons.AccountDenied, published.Reason);
            Assert.Equal("locked", published.StatusReason);
            Assert.Equal("Google", published.Provider);
        }

        [Fact]
        public async Task CompleteRegistration_PublishesLoginSucceededForTheVerifiedRegistration() {
            var result = await Service().CompleteRegistrationAsync(_user, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal(AuthenticationMethod.RegistrationVerification, _events.Only<LoginSucceeded>().Method);
        }

        [Fact]
        public async Task WithoutAPublisher_LoginBehavesAsBefore() {
            var service = new UserAccountService<IdentityUser, string>(_users.Object, _signIn.Object,
                Array.Empty<IExternalLoginProvider<IdentityUser>>(), Mock.Of<IAuthenticationHandlerProvider>(),
                Mock.Of<IHttpContextAccessor>(), Mock.Of<IUserClaimsPrincipalFactory<IdentityUser>>(),
                Mock.Of<IAuthenticationSchemeProvider>(), sessionIssuer: _issuer.Object);

            var success = await service.LoginAsync(_user.UserName, Password, TestContext.Current.CancellationToken);
            var failure = await service.LoginAsync("nobody", Password, TestContext.Current.CancellationToken);

            Assert.True(success.Succeeded);
            Assert.Equal(["AuthenticationFailed"], ErrorCodes(failure));
        }
    }
}
