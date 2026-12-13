using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.Endpoints.EmailChange;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.EmailChange.Contracts;
using RuntimeApps.Authentication.Features.EmailChange.Models;
using RuntimeApps.Authentication.Features.EmailChange.Services;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.PasswordRecovery.Contracts;
using RuntimeApps.Authentication.Features.Reauthentication.Services;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
using TestUser = Microsoft.AspNetCore.Identity.IdentityUser<int>;

namespace RuntimeApps.Authentication.Test {
    /// <summary>The administrator's direct change, and the notifier shared with the verified change.</summary>
    public class AdminEmailChangeTest {
        private const string NewEmail = "new@example.com";

        private readonly TestUser _user = new() {
            Id = 1,
            Email = "old@example.com",
            UserName = "old@example.com",
            EmailConfirmed = true
        };
        private readonly Mock<IForgotPasswordVerificationWorkflow<TestUser, int>> _workflow = new();
        private readonly Mock<IUserEmailManager<TestUser>> _emails = new();
        private readonly Mock<ISessionRevocationService<TestUser>> _sessions = new();
        private readonly Mock<IVerificationRequestStore<int>> _store = new();
        private readonly Mock<IEmailChangeNotifier<TestUser>> _notifier = new();
        private readonly RecordingEventPublisher _events = new();

        public AdminEmailChangeTest() {
            _emails.Setup(e => e.FindByEmailAsync(It.IsAny<string>())).ReturnsAsync((TestUser)null);
            _emails.Setup(e => e.GenerateChangeEmailTokenAsync(It.IsAny<TestUser>(), It.IsAny<string>())).ReturnsAsync("token");
            _emails.Setup(e => e.ChangeEmailAsync(It.IsAny<TestUser>(), It.IsAny<string>(), "token"))
                .Callback<TestUser, string, string>((user, email, _) => { user.Email = email; user.EmailConfirmed = true; })
                .ReturnsAsync(IdentityResult.Success);
        }

        private EmailChangeService<TestUser, int> Sut(bool notifier = true, bool store = true, bool sessions = true) {
            var lockout = Mock.Of<IUserLockoutManager<TestUser>>();
            var reauthenticator = new Mock<Reauthenticator<TestUser>>(lockout, Mock.Of<IUserPasswordManager<TestUser>>(),
                Mock.Of<ISignInManager<TestUser>>(), Mock.Of<IUserLoginManager<TestUser>>(), Array.Empty<IExternalLoginProvider<TestUser>>());
            return new(_workflow.Object, _emails.Object, lockout, reauthenticator.Object, new UpperInvariantLookupNormalizer(),
                Options.Create(new VerificationOptions()), null, sessions ? _sessions.Object : null,
                store ? _store.Object : null, notifier ? _notifier.Object : null, NullLogger<EmailChangeService<TestUser, int>>.Instance, eventPublisher: _events);
        }

        [Fact]
        public async Task TheAddressChanges_SessionsEnd_PendingChangesAreCancelled_AndThePreviousAddressIsTold() {
            var result = await Sut().SetEmailAsAdministratorAsync(_user, " new@example.com ", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal(NewEmail, _user.Email);
            Assert.True(_user.EmailConfirmed);
            // The user name followed the address because it was the old address.
            _emails.Verify(e => e.ChangeEmailAsync(_user, NewEmail, "token"), Times.Once);
            _sessions.Verify(s => s.RevokeAllSessionsAsync(_user, It.IsAny<string>(), CancellationToken.None), Times.Once);
            _store.Verify(s => s.SupersedeOtherPendingAsync(1, VerificationPurpose.EmailChange, VerificationChannel.Email, default, CancellationToken.None), Times.Once);
            _notifier.Verify(n => n.NotifyEmailChangedAsync(_user, "old@example.com", NewEmail, EmailChangeInitiator.Administrator, CancellationToken.None), Times.Once);
        }

        [Fact]
        public async Task TheAdministratorChange_PublishesEmailChanged_WithoutEitherAddress() {
            Assert.True((await Sut().SetEmailAsAdministratorAsync(_user, NewEmail, TestContext.Current.CancellationToken)).Succeeded);

            var published = _events.Only<EmailChanged>();
            Assert.Equal(EmailChangeInitiator.Administrator, published.Initiator);
            Assert.Equal("1", published.SubjectUserId);
            Assert.DoesNotContain("example.com", _events.Serialized());
        }

        [Fact]
        public async Task ARejectedAdministratorChange_PublishesNothing() {
            var result = await Sut().SetEmailAsAdministratorAsync(_user, "not-an-email", TestContext.Current.CancellationToken);

            Assert.False(result.Succeeded);
            Assert.Empty(_events.Events);
        }

        [Fact]
        public async Task TheUserName_FollowsOnlyWhenItWasTheOldAddress() {
            await Sut().SetEmailAsAdministratorAsync(_user, NewEmail, TestContext.Current.CancellationToken);
            Assert.Equal(NewEmail, _user.UserName);

            var custom = new TestUser {
                Id = 2,
                Email = "a@example.com",
                UserName = "alice",
                EmailConfirmed = true
            };
            await Sut().SetEmailAsAdministratorAsync(custom, "b@example.com", TestContext.Current.CancellationToken);
            Assert.Equal("alice", custom.UserName);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("not-an-email")]
        [InlineData("Alice <alice@example.com>")]
        public async Task AnInvalidAddress_IsRejected_AndNothingHappens(string input) {
            var result = await Sut().SetEmailAsAdministratorAsync(_user, input, TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.BadRequest, result.Code);
            NothingChanged();
        }

        [Fact]
        public async Task AnAddressAnotherAccountHolds_IsAConflict_AndNothingHappens() {
            _emails.Setup(e => e.FindByEmailAsync(NewEmail)).ReturnsAsync(new TestUser {
                Id = 2,
                Email = NewEmail
            });

            var result = await Sut().SetEmailAsAdministratorAsync(_user, NewEmail, TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.Conflict, result.Code);
            Assert.Equal("old@example.com", _user.Email);
            NothingChanged();
        }

        [Fact]
        public async Task ADuplicateFoundByIdentity_IsAlsoAConflict() {
            _emails.Setup(e => e.ChangeEmailAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<string>()))
                .ReturnsAsync(IdentityResult.Failed(new IdentityError { Code = "DuplicateEmail" }));

            var result = await Sut().SetEmailAsAdministratorAsync(_user, NewEmail, TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.Conflict, result.Code);
            Assert.Equal("old@example.com", _user.Email);
            NothingChanged();
        }

        [Fact]
        public async Task OtherIdentityErrors_AreReturned_AndNothingHappens() {
            _emails.Setup(e => e.ChangeEmailAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<string>()))
                .ReturnsAsync(IdentityResult.Failed(new IdentityError { Code = "InvalidEmail" }));

            var result = await Sut().SetEmailAsAdministratorAsync(_user, NewEmail, TestContext.Current.CancellationToken);

            Assert.Equal(ResultCode.BadRequest, result.Code);
            Assert.Equal("InvalidEmail", Assert.Single(result.Errors).Code);
            NothingChanged();
        }

        [Fact]
        public async Task TheAlreadyConfirmedAddress_IsASilentNoOp() {
            var result = await Sut().SetEmailAsAdministratorAsync(_user, "OLD@example.com", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            _emails.Verify(e => e.ChangeEmailAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<string>()), Times.Never);
            NothingChanged();
        }

        [Fact]
        public async Task TheSameButUnconfirmedAddress_GetsConfirmed() {
            _user.EmailConfirmed = false;

            var result = await Sut().SetEmailAsAdministratorAsync(_user, "old@example.com", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.True(_user.EmailConfirmed);
        }

        [Fact]
        public async Task AFailingNotifier_IsLoggedAndNeverFailsTheChange() {
            _notifier.Setup(n => n.NotifyEmailChangedAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<EmailChangeInitiator>(), It.IsAny<CancellationToken>()))
                .ThrowsAsync(new InvalidOperationException("smtp down"));

            var result = await Sut().SetEmailAsAdministratorAsync(_user, NewEmail, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal(NewEmail, _user.Email);
        }

        [Fact]
        public async Task WithoutTheOptionalServices_TheChangeStillWorks() {
            var result = await Sut(notifier: false, store: false, sessions: false).SetEmailAsAdministratorAsync(_user, NewEmail, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal(NewEmail, _user.Email);
        }

        [Fact]
        public async Task TheVerifiedChange_TellsThePreviousAddress_AsTheUser() {
            var changed = new TestUser {
                Id = 1,
                Email = NewEmail,
                UserName = NewEmail,
                EmailConfirmed = true
            };
            _workflow.Setup(w => w.CheckAsync("handle", "123456", VerificationPurpose.EmailChange, VerificationChannel.Email, It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result<TestUser>(_user));
            _workflow.Setup(w => w.VerifyAsync("handle", "123456", VerificationPurpose.EmailChange, VerificationChannel.Email, It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result<TestUser>(changed));

            var result = await Sut().VerifyAsync(_user, "handle", "123456", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            _notifier.Verify(n => n.NotifyEmailChangedAsync(changed, "old@example.com", NewEmail, EmailChangeInitiator.User, CancellationToken.None), Times.Once);
        }

        [Fact]
        public async Task ARejectedVerification_NotifiesNobody() {
            _workflow.Setup(w => w.CheckAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<VerificationPurpose>(), It.IsAny<VerificationChannel>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result<TestUser>(ResultCode.BadRequest, Result.CreateErrors(VerificationErrorCodes.InvalidCode, "no")));

            await Sut().VerifyAsync(_user, "handle", "000000", TestContext.Current.CancellationToken);

            _notifier.Verify(n => n.NotifyEmailChangedAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<EmailChangeInitiator>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        // ---- endpoint ---------------------------------------------------------------------------------------------------

        [Fact]
        public async Task Endpoint_Returns204_ForAKnownUser() {
            using var host = CreateHost(out var service, out _);

            var response = await host.Send("admin/users/{userId}/email", "{\"NewEmail\":\"new@example.com\"}", userId: "9", method: "PUT", routeValues: new() { ["userId"] = "1" });

            Assert.Equal(StatusCodes.Status204NoContent, response.Status);
            service.Verify(s => s.SetEmailAsAdministratorAsync(_user, NewEmail, It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task Endpoint_Returns404_ForAnUnknownUser_AndDoesNoWork() {
            using var host = CreateHost(out var service, out var users);
            users.Setup(u => u.FindByIdAsync("404")).ReturnsAsync((TestUser)null);

            var response = await host.Send("admin/users/{userId}/email", "{\"NewEmail\":\"new@example.com\"}", userId: "9", method: "PUT", routeValues: new() { ["userId"] = "404" });

            Assert.Equal(StatusCodes.Status404NotFound, response.Status);
            Assert.Empty(service.Invocations);
        }

        [Theory]
        [InlineData(ResultCode.BadRequest, StatusCodes.Status400BadRequest)]
        [InlineData(ResultCode.Conflict, StatusCodes.Status409Conflict)]
        public async Task Endpoint_MapsFailuresToTheirStatusCodes(ResultCode code, int status) {
            using var host = CreateHost(out var service, out _);
            service.Setup(s => s.SetEmailAsAdministratorAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result(code, Result.CreateErrors("EmailInUse", "x")));

            var response = await host.Send("admin/users/{userId}/email", "{\"NewEmail\":\"new@example.com\"}", userId: "9", method: "PUT", routeValues: new() { ["userId"] = "1" });

            Assert.Equal(status, response.Status);
        }

        [Fact]
        public void Endpoint_IsClosedByDefault_ToAdministrators() {
            using var host = CreateHost(out _, out _);

            var authorize = Assert.Single(host.Endpoint("admin/users/{userId}/email").Metadata.GetOrderedMetadata<IAuthorizeData>());

            Assert.Equal("Administrator", authorize.Roles);
        }

        [Fact]
        public void Endpoint_UsesTheNamedPolicy_WhenGiven() {
            using var host = CreateHost(out _, out _, "EmailAdmin");

            var authorize = Assert.Single(host.Endpoint("admin/users/{userId}/email").Metadata.GetOrderedMetadata<IAuthorizeData>());

            Assert.Equal("EmailAdmin", authorize.Policy);
            Assert.Null(authorize.Roles);
        }

        [Fact]
        public void Endpoint_DeclaresItsStatusCodes() {
            using var host = CreateHost(out _, out _);

            var statuses = host.Endpoint("admin/users/{userId}/email").Metadata.GetOrderedMetadata<IProducesResponseTypeMetadata>().Select(m => m.StatusCode).ToArray();

            Assert.All(new[] { 204, 400, 401, 403, 404, 409 }, status => Assert.Contains(status, statuses));
        }

        [Fact]
        public void Mapping_WithoutTheServices_FailsAtStartupWithAClearMessage() {
            var error = Assert.Throws<InvalidOperationException>(() => {
                using var host = EndpointTestHarness.Create(_ => { }, routes => routes.MapUpdateUserEmailApi<TestUser>());
            });

            Assert.Contains("AddEmailChange", error.Message);
        }

        private void NothingChanged() {
            _sessions.Verify(s => s.RevokeAllSessionsAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
            _store.Verify(s => s.SupersedeOtherPendingAsync(It.IsAny<int>(), It.IsAny<VerificationPurpose>(), It.IsAny<VerificationChannel>(), It.IsAny<int>(), It.IsAny<CancellationToken>()), Times.Never);
            _notifier.Verify(n => n.NotifyEmailChangedAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<EmailChangeInitiator>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        private EndpointTestHarness CreateHost(out Mock<IEmailChangeService<TestUser>> email, out Mock<IUserManager<TestUser>> users, string policy = null) {
            var service = new Mock<IEmailChangeService<TestUser>>();
            service.Setup(s => s.SetEmailAsAdministratorAsync(It.IsAny<TestUser>(), It.IsAny<string>(), It.IsAny<CancellationToken>())).ReturnsAsync(new Result());
            var userManager = new Mock<IUserManager<TestUser>>();
            userManager.Setup(u => u.FindByIdAsync("1")).ReturnsAsync(_user);
            email = service;
            users = userManager;
            return EndpointTestHarness.Create(services => {
                services.AddSingleton(service.Object);
                services.AddSingleton(userManager.Object);
            }, routes => routes.MapUpdateUserEmailApi<TestUser>(policy));
        }
    }
}
