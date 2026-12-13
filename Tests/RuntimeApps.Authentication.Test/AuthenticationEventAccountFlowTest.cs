using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.Account.Services;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using RuntimeApps.Authentication.Features.PasswordRecovery.Contracts;
using RuntimeApps.Authentication.Features.PasswordRecovery.Models;
using RuntimeApps.Authentication.Features.PasswordRecovery.Services;
using RuntimeApps.Authentication.Features.RefreshTokens.Contracts;
using RuntimeApps.Authentication.Features.RefreshTokens.Models;
using RuntimeApps.Authentication.Features.Registration.Services;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;

namespace RuntimeApps.Authentication.Test {
    /// <summary>Events from registration, password reset and the session issuers.</summary>
    public class AuthenticationEventAccountFlowTest {
        private const string Password = "S3cret-Passw0rd!";

        // ---- registration ----

        private static RegistrationService<IdentityUser, string> Registration(Mock<IUserManager<IdentityUser>> users,
                                                                              Mock<IUserEmailManager<IdentityUser>> emails,
                                                                              Mock<IVerificationWorkflowService<IdentityUser, string>> workflow,
                                                                              RecordingEventPublisher events) {
            var validator = new Mock<IPasswordValidator<IdentityUser>>();
            validator.Setup(v => v.ValidateAsync(It.IsAny<UserManager<IdentityUser>>(), It.IsAny<IdentityUser>(), It.IsAny<string>()))
                .ReturnsAsync(IdentityResult.Success);
            var identityManager = new Mock<UserManager<IdentityUser>>(
                Mock.Of<IUserStore<IdentityUser>>(), null, new PasswordHasher<IdentityUser>(), null, null, null, null, null, null).Object;
            return new RegistrationService<IdentityUser, string>(users.Object, emails.Object, workflow.Object,
                Mock.Of<IUserAccountService<IdentityUser>>(), [validator.Object], identityManager,
                Microsoft.Extensions.Options.Options.Create(new VerificationOptions()), eventPublisher: events);
        }

        private static Mock<IVerificationWorkflowService<IdentityUser, string>> StartingWorkflow() {
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            workflow.Setup(w => w.StartAsync(It.IsAny<IdentityUser>(), VerificationPurpose.Registration, VerificationChannel.Email,
                    It.IsAny<string>(), null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Success("opaque-handle-VALUE", DateTimeOffset.UtcNow.AddMinutes(10)));
            return workflow;
        }

        [Fact]
        public async Task Register_NewAccount_PublishesUserRegistered_WithoutEmailOrPassword() {
            var users = new Mock<IUserManager<IdentityUser>>();
            var emails = new Mock<IUserEmailManager<IdentityUser>>();
            var events = new RecordingEventPublisher();
            var user = new IdentityUser {
                Email = "new@example.com",
                UserName = "new@example.com"
            };
            emails.Setup(m => m.FindByEmailAsync(user.Email)).ReturnsAsync((IdentityUser)null);
            users.Setup(m => m.CreateAsync(user, Password)).ReturnsAsync(IdentityResult.Success);
            users.Setup(m => m.UpdateAsync(user)).ReturnsAsync(IdentityResult.Success);

            var result = await Registration(users, emails, StartingWorkflow(), events)
                .RegisterAsync(user, Password, TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            var published = events.Only<UserRegistered>();
            Assert.Equal(user.Id, published.SubjectUserId);
            Assert.Null(published.Provider);
            var serialized = events.Serialized();
            Assert.DoesNotContain(Password, serialized);
            Assert.DoesNotContain("new@example.com", serialized);
            Assert.DoesNotContain("opaque-handle-VALUE", serialized);
        }

        [Fact]
        public async Task Register_ExistingConfirmedOrPendingAccount_PublishesNoRegistration() {
            var users = new Mock<IUserManager<IdentityUser>>();
            var emails = new Mock<IUserEmailManager<IdentityUser>>();
            var events = new RecordingEventPublisher();
            var confirmed = new IdentityUser {
                Email = "confirmed@example.com",
                EmailConfirmed = true
            };
            var pending = new IdentityUser { Email = "pending@example.com" };
            emails.Setup(m => m.FindByEmailAsync(confirmed.Email)).ReturnsAsync(confirmed);
            emails.Setup(m => m.FindByEmailAsync(pending.Email)).ReturnsAsync(pending);
            users.Setup(m => m.UpdateAsync(pending)).ReturnsAsync(IdentityResult.Success);
            var service = Registration(users, emails, StartingWorkflow(), events);

            await service.RegisterAsync(new IdentityUser { Email = confirmed.Email }, Password, TestContext.Current.CancellationToken);
            await service.RegisterAsync(new IdentityUser { Email = pending.Email }, Password, TestContext.Current.CancellationToken);

            // Neither creates an account, so neither is a registration, and the events cannot be used to find existing addresses.
            Assert.Empty(events.Events);
        }

        [Fact]
        public async Task Register_DuplicateRace_PublishesNoRegistration() {
            var users = new Mock<IUserManager<IdentityUser>>();
            var emails = new Mock<IUserEmailManager<IdentityUser>>();
            var events = new RecordingEventPublisher();
            var user = new IdentityUser { Email = "race@example.com" };
            emails.Setup(m => m.FindByEmailAsync(user.Email)).ReturnsAsync((IdentityUser)null);
            users.Setup(m => m.CreateAsync(user, Password))
                .ReturnsAsync(IdentityResult.Failed(new IdentityError { Code = "DuplicateEmail" }));

            await Registration(users, emails, StartingWorkflow(), events).RegisterAsync(user, Password, TestContext.Current.CancellationToken);

            Assert.Empty(events.Events);
        }

        // ---- password reset ----

        private static (ForgotPasswordService<IdentityUser, string> Service, Mock<IForgotPasswordVerificationWorkflow<IdentityUser, string>> Workflow,
            Mock<IUserPasswordManager<IdentityUser>> Passwords) ForgotPassword(RecordingEventPublisher events) {
            var workflow = new Mock<IForgotPasswordVerificationWorkflow<IdentityUser, string>>();
            var passwords = new Mock<IUserPasswordManager<IdentityUser>>();
            var identityManager = new UserManager<IdentityUser>(
                Mock.Of<IUserStore<IdentityUser>>(), Microsoft.Extensions.Options.Options.Create(new IdentityOptions()),
                new PasswordHasher<IdentityUser>(), Array.Empty<IUserValidator<IdentityUser>>(),
                Array.Empty<IPasswordValidator<IdentityUser>>(), new UpperInvariantLookupNormalizer(), new IdentityErrorDescriber(),
                new Microsoft.Extensions.DependencyInjection.ServiceCollection().BuildServiceProvider(),
                NullLogger<UserManager<IdentityUser>>.Instance);
            var service = new ForgotPasswordService<IdentityUser, string>(
                Mock.Of<IUserEmailManager<IdentityUser>>(), passwords.Object, identityManager, workflow.Object,
                Array.Empty<IPasswordValidator<IdentityUser>>(), NullLogger<ForgotPasswordService<IdentityUser, string>>.Instance,
                Microsoft.Extensions.Options.Options.Create(new ForgotPasswordOptions()), eventPublisher: events);
            return (service, workflow, passwords);
        }

        [Fact]
        public async Task ResetPassword_Success_PublishesPasswordReset_WithoutAnyCredential() {
            var events = new RecordingEventPublisher();
            var (service, workflow, passwords) = ForgotPassword(events);
            var user = new IdentityUser {
                Email = "person@example.com",
                EmailConfirmed = true
            };
            workflow.Setup(w => w.CheckAsync(It.IsAny<string>(), It.IsAny<string>(), VerificationPurpose.PasswordReset,
                VerificationChannel.Email, It.IsAny<CancellationToken>())).ReturnsAsync(new Result<IdentityUser>(user));
            workflow.Setup(w => w.VerifyAsync(It.IsAny<string>(), It.IsAny<string>(), VerificationPurpose.PasswordReset,
                VerificationChannel.Email, It.IsAny<CancellationToken>())).ReturnsAsync(new Result<IdentityUser>(user));
            passwords.Setup(m => m.GeneratePasswordResetTokenAsync(user)).ReturnsAsync("identity-reset-token-VALUE");
            passwords.Setup(m => m.ResetPasswordAsync(user, "identity-reset-token-VALUE", "NewPassw0rd!-VALUE"))
                .ReturnsAsync(IdentityResult.Success);

            var result = await service.ResetAsync("handle-VALUE", "123456-VALUE", "NewPassw0rd!-VALUE", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            var published = events.Only<PasswordReset>();
            Assert.Equal(user.Id, published.SubjectUserId);
            var serialized = events.Serialized();
            foreach(var secret in new[] { "handle-VALUE", "123456-VALUE", "NewPassw0rd!-VALUE", "identity-reset-token-VALUE", "person@example.com" })
                Assert.DoesNotContain(secret, serialized);
        }

        [Fact]
        public async Task ResetPassword_InvalidCredential_PublishesNoPasswordReset() {
            var events = new RecordingEventPublisher();
            var (service, workflow, _) = ForgotPassword(events);
            workflow.Setup(w => w.CheckAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<VerificationPurpose>(),
                It.IsAny<VerificationChannel>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new Result<IdentityUser>(ResultCode.BadRequest, Result.CreateErrors("x", "y")));

            var result = await service.ResetAsync("handle", "wrong", "NewPassw0rd!", TestContext.Current.CancellationToken);

            Assert.False(result.Succeeded);
            Assert.Empty(events.Events);
        }

        // ---- session issuers ----

        [Fact]
        public async Task JwtIssuer_ReportsTheIssuedSessionThroughTheContext() {
            var user = new IdentityUser { Id = "u1" };
            var sessionId = Guid.NewGuid();
            var jwt = new Mock<IJwtProvider<IdentityUser>>();
            jwt.Setup(p => p.GenerateTokenAsync(user, It.IsAny<CancellationToken>())).ReturnsAsync(new Token { AuthenticationToken = "access" });
            var refresh = new Mock<IRefreshTokenService<string>>();
            refresh.Setup(s => s.CreateSessionAsync("u1", null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(new RefreshTokenSession<string> {
                    UserId = "u1",
                    SessionId = sessionId,
                    RefreshToken = "refresh",
                    ExpiresAt = DateTimeOffset.UtcNow.AddDays(1)
                });
            var context = new AuthenticationSessionContext();
            var issuer = new JwtAuthenticationSessionIssuer<IdentityUser, string>(jwt.Object, refresh.Object, context);

            var token = await issuer.IssueAsync(user, TestContext.Current.CancellationToken);

            Assert.Equal(sessionId, token.SessionId);
            Assert.Equal(sessionId, context.SessionId);
        }

        [Fact]
        public async Task JwtIssuer_WithoutRefreshTokens_LeavesTheContextEmpty() {
            var user = new IdentityUser { Id = "u1" };
            var jwt = new Mock<IJwtProvider<IdentityUser>>();
            jwt.Setup(p => p.GenerateTokenAsync(user, It.IsAny<CancellationToken>())).ReturnsAsync(new Token { AuthenticationToken = "access" });
            var context = new AuthenticationSessionContext();

            await new JwtAuthenticationSessionIssuer<IdentityUser, string>(jwt.Object, null, context)
                .IssueAsync(user, TestContext.Current.CancellationToken);

            Assert.Null(context.SessionId);
        }
    }
}
