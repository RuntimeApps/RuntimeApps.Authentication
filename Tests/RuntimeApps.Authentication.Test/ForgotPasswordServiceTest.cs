using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Features.Account.Services;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Features.ExternalLogin.Models;
using RuntimeApps.Authentication.Features.ExternalLogin.Providers;
using RuntimeApps.Authentication.Features.ExternalLogin.Services;
using RuntimeApps.Authentication.Features.PasswordRecovery.Contracts;
using RuntimeApps.Authentication.Features.PasswordRecovery.Models;
using RuntimeApps.Authentication.Features.PasswordRecovery.Services;
using RuntimeApps.Authentication.Features.RefreshTokens.Contracts;
using RuntimeApps.Authentication.Features.RefreshTokens.Models;
using RuntimeApps.Authentication.Features.RefreshTokens.Services;
using RuntimeApps.Authentication.Features.Registration.Contracts;
using RuntimeApps.Authentication.Features.Registration.Models;
using RuntimeApps.Authentication.Features.Registration.Services;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Features.Verification.Services;
using RuntimeApps.Authentication.Identity;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Identity.Models;
using RuntimeApps.Authentication.Shared.Models;
using Xunit;

namespace RuntimeApps.Authentication.Test {
    public class ForgotPasswordServiceTest {
        [Fact]
        public async Task Request_UnknownEmail_ReturnsGenericResponseWithNonexistentHandle() {
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IForgotPasswordVerificationWorkflow<IdentityUser, string>>();
            emailManager.Setup(manager => manager.FindByEmailAsync("missing@example.com"))
                .ReturnsAsync((IdentityUser)null);

            var service = CreateService(emailManager, workflow);
            var response = await service.RequestAsync("missing@example.com", TestContext.Current.CancellationToken);

            Assert.False(string.IsNullOrWhiteSpace(response.VerificationHandle));
            Assert.Equal(43, response.VerificationHandle.Length);
            workflow.Verify(workflow => workflow.StartAsync(
                It.IsAny<IdentityUser>(), It.IsAny<VerificationPurpose>(), It.IsAny<VerificationChannel>(),
                It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task Request_ConfirmedEmail_ReturnsStartedVerificationHandle() {
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IForgotPasswordVerificationWorkflow<IdentityUser, string>>();
            var user = new IdentityUser {
                Email = "person@example.com",
                EmailConfirmed = true
            };
            emailManager.Setup(manager => manager.FindByEmailAsync(user.Email)).ReturnsAsync(user);
            workflow.Setup(service => service.StartAsync(
                    user, VerificationPurpose.PasswordReset, VerificationChannel.Email, user.Email,
                    null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Success("real-handle", DateTimeOffset.UtcNow.AddMinutes(10)));

            var service = CreateService(emailManager, workflow);
            var response = await service.RequestAsync(user.Email, TestContext.Current.CancellationToken);

            Assert.Equal("real-handle", response.VerificationHandle);
            workflow.Verify(service => service.StartAsync(
                user, VerificationPurpose.PasswordReset, VerificationChannel.Email, user.Email,
                null, null, It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task Request_UnconfirmedEmail_DoesNotStartVerification() {
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IForgotPasswordVerificationWorkflow<IdentityUser, string>>();
            var user = new IdentityUser {
                Email = "unconfirmed@example.com",
                EmailConfirmed = false
            };
            emailManager.Setup(manager => manager.FindByEmailAsync(user.Email)).ReturnsAsync(user);

            var service = CreateService(emailManager, workflow);
            var response = await service.RequestAsync(user.Email, TestContext.Current.CancellationToken);

            Assert.False(string.IsNullOrWhiteSpace(response.VerificationHandle));
            workflow.Verify(service => service.StartAsync(
                It.IsAny<IdentityUser>(), It.IsAny<VerificationPurpose>(), It.IsAny<VerificationChannel>(),
                It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task Request_ConfirmedEmailInLinkMode_DoesNotReturnVerificationHandle() {
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IForgotPasswordVerificationWorkflow<IdentityUser, string>>();
            var user = new IdentityUser {
                Email = "person@example.com",
                EmailConfirmed = true
            };
            emailManager.Setup(manager => manager.FindByEmailAsync(user.Email)).ReturnsAsync(user);
            workflow.Setup(service => service.StartAsync(
                    user, VerificationPurpose.PasswordReset, VerificationChannel.Email, user.Email,
                    null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Success("real-handle", DateTimeOffset.UtcNow.AddMinutes(10)));

            var service = CreateService(emailManager, workflow, ForgotPasswordMethod.Link);
            var response = await service.RequestAsync(user.Email, TestContext.Current.CancellationToken);

            Assert.Null(response.VerificationHandle);
            workflow.Verify(service => service.StartAsync(
                user, VerificationPurpose.PasswordReset, VerificationChannel.Email, user.Email,
                null, null, It.IsAny<CancellationToken>()), Times.Once);
        }

        private static ForgotPasswordService<IdentityUser, string> CreateService(
            Mock<IUserEmailManager<IdentityUser>> emailManager,
            Mock<IForgotPasswordVerificationWorkflow<IdentityUser, string>> workflow,
            ForgotPasswordMethod method = ForgotPasswordMethod.VerificationCode) {
            var store = new Mock<IUserStore<IdentityUser>>();
            var identityManager = new UserManager<IdentityUser>(
                store.Object,
                Options.Create(new IdentityOptions()),
                new PasswordHasher<IdentityUser>(),
                Array.Empty<IUserValidator<IdentityUser>>(),
                Array.Empty<IPasswordValidator<IdentityUser>>(),
                new UpperInvariantLookupNormalizer(),
                new IdentityErrorDescriber(),
                new ServiceCollection().BuildServiceProvider(),
                NullLogger<UserManager<IdentityUser>>.Instance);

            return new ForgotPasswordService<IdentityUser, string>(
                emailManager.Object,
                Mock.Of<IUserPasswordManager<IdentityUser>>(),
                identityManager,
                workflow.Object,
                Array.Empty<IPasswordValidator<IdentityUser>>(),
                NullLogger<ForgotPasswordService<IdentityUser, string>>.Instance,
                Options.Create(new ForgotPasswordOptions {
                    Method = method,
                    FrontendResetUrl = method == ForgotPasswordMethod.Link
                        ? "https://frontend.example.com/reset-password"
                        : null
                }),
                new ServiceCollection().BuildServiceProvider().GetService<ISessionRevocationService<IdentityUser>>());
        }
    }
}
