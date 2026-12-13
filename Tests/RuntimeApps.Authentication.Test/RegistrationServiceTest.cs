using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.Registration.Models;
using RuntimeApps.Authentication.Features.Registration.Services;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
namespace RuntimeApps.Authentication.Test {
    public class RegistrationServiceTest {
        [Fact]
        public async Task Register_NewUser_CreatesPendingAccountAndStartsVerification() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var user = new IdentityUser {
                Email = "new@example.com",
                UserName = "new@example.com"
            };
            var expiresAt = DateTimeOffset.UtcNow.AddMinutes(10);

            emailManager.Setup(manager => manager.FindByEmailAsync(user.Email)).ReturnsAsync((IdentityUser)null);
            userManager.Setup(manager => manager.CreateAsync(user, "StrongPassword!1")).ReturnsAsync(IdentityResult.Success);
            userManager.Setup(manager => manager.UpdateAsync(user)).ReturnsAsync(IdentityResult.Success);
            workflow.Setup(service => service.StartAsync(
                    user, VerificationPurpose.Registration, VerificationChannel.Email, user.Email,
                    null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Success("opaque-handle", expiresAt));

            var service = CreateService(userManager, emailManager, workflow, account);
            var result = await service.RegisterAsync(user, "StrongPassword!1", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal("opaque-handle", result.Data.VerificationHandle);
            Assert.Equal(GenericRegistrationMessage, result.Data.Message);
            Assert.False(user.EmailConfirmed);
            userManager.Verify(manager => manager.CreateAsync(user, "StrongPassword!1"), Times.Once);
            account.Verify(manager => manager.CompleteRegistrationAsync(It.IsAny<IdentityUser>()), Times.Never);
        }

        [Fact]
        public async Task Register_NewUser_ConcurrencyConflictAfterVerificationStarts_ReturnsGenericResponseWithoutTheRealHandle() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var user = new IdentityUser {
                Email = "new@example.com",
                UserName = "new@example.com"
            };
            emailManager.Setup(manager => manager.FindByEmailAsync(user.Email)).ReturnsAsync((IdentityUser)null);
            userManager.Setup(manager => manager.CreateAsync(user, "StrongPassword!1")).ReturnsAsync(IdentityResult.Success);
            userManager.Setup(manager => manager.UpdateAsync(user)).ReturnsAsync(IdentityResult.Failed(new IdentityError { Code = "ConcurrencyFailure" }));
            workflow.Setup(service => service.StartAsync(user, VerificationPurpose.Registration, VerificationChannel.Email,
                    user.Email, null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Success("real-handle", DateTimeOffset.UtcNow.AddMinutes(10)));

            var result = await CreateService(userManager, emailManager, workflow, account).RegisterAsync(user, "StrongPassword!1", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.NotEqual("real-handle", result.Data.VerificationHandle);
            Assert.Equal(GenericRegistrationMessage, result.Data.Message);
        }

        [Fact]
        public async Task Register_ExistingPendingUser_ReplacesPasswordAndProfileOnlyAfterTheRequestIsCreated() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var existing = new IdentityUser {
                Email = "pending@example.com",
                UserName = "old-name",
                PhoneNumber = "111",
                PhoneNumberConfirmed = true,
                PasswordHash = "attacker-hash",
                SecurityStamp = "old-stamp"
            };
            var requested = new IdentityUser {
                Email = existing.Email,
                UserName = "new-name",
                PhoneNumber = "222"
            };
            var calls = new List<string>();
            IdentityUser written = null;

            emailManager.Setup(manager => manager.FindByEmailAsync(existing.Email)).ReturnsAsync(existing);
            workflow.Setup(service => service.StartAsync(existing, VerificationPurpose.Registration, VerificationChannel.Email,
                    existing.Email, null, null, It.IsAny<CancellationToken>()))
                .Callback(() => {
                    calls.Add("start");
                    // The account still has the old data while the request is being created.
                    Assert.Equal("attacker-hash", existing.PasswordHash);
                })
                .ReturnsAsync(VerificationOperationResult.Success("new-handle", DateTimeOffset.UtcNow.AddMinutes(10)));
            userManager.Setup(manager => manager.UpdateAsync(existing))
                .Callback<IdentityUser>(item => { calls.Add("update"); written = item; })
                .ReturnsAsync(IdentityResult.Success);

            var result = await CreateService(userManager, emailManager, workflow, account)
                .RegisterAsync(requested, "OwnerPassword!1", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal("new-handle", result.Data.VerificationHandle);
            Assert.Equal(["start", "update"], calls);
            Assert.Same(existing, written);
            Assert.Equal(PasswordVerificationResult.Success,
                new PasswordHasher<IdentityUser>().VerifyHashedPassword(existing, existing.PasswordHash, "OwnerPassword!1"));
            Assert.NotEqual("old-stamp", existing.SecurityStamp);
            Assert.Equal("new-name", existing.UserName);
            Assert.Equal("222", existing.PhoneNumber);
            Assert.False(existing.PhoneNumberConfirmed);
            Assert.False(existing.EmailConfirmed);
            userManager.Verify(manager => manager.CreateAsync(It.IsAny<IdentityUser>(), It.IsAny<string>()), Times.Never);
        }

        [Fact]
        public async Task Register_AttackerThenOwner_OnlyTheOwnersPasswordWorks() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var pending = new IdentityUser {
                Email = "victim@example.com",
                UserName = "victim@example.com"
            };
            emailManager.Setup(manager => manager.FindByEmailAsync(pending.Email)).ReturnsAsync(pending);
            workflow.Setup(service => service.StartAsync(pending, VerificationPurpose.Registration, VerificationChannel.Email,
                    pending.Email, null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Success("handle", DateTimeOffset.UtcNow.AddMinutes(10)));
            userManager.Setup(manager => manager.UpdateAsync(pending)).ReturnsAsync(IdentityResult.Success);
            var service = CreateService(userManager, emailManager, workflow, account);

            await service.RegisterAsync(new IdentityUser { Email = pending.Email }, "AttackerPassword!1", TestContext.Current.CancellationToken);
            await service.RegisterAsync(new IdentityUser { Email = pending.Email }, "OwnerPassword!1", TestContext.Current.CancellationToken);

            var hasher = new PasswordHasher<IdentityUser>();
            Assert.Equal(PasswordVerificationResult.Success, hasher.VerifyHashedPassword(pending, pending.PasswordHash, "OwnerPassword!1"));
            Assert.Equal(PasswordVerificationResult.Failed, hasher.VerifyHashedPassword(pending, pending.PasswordHash, "AttackerPassword!1"));
        }

        [Fact]
        public async Task Register_ExistingPendingUser_ConcurrencyConflict_ReturnsGenericResponseWithoutTheRealHandle() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var existing = new IdentityUser {
                Email = "pending@example.com",
                UserName = "pending@example.com"
            };
            emailManager.Setup(manager => manager.FindByEmailAsync(existing.Email)).ReturnsAsync(existing);
            workflow.Setup(service => service.StartAsync(existing, VerificationPurpose.Registration, VerificationChannel.Email,
                    existing.Email, null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Success("real-handle", DateTimeOffset.UtcNow.AddMinutes(10)));
            userManager.Setup(manager => manager.UpdateAsync(existing))
                .ReturnsAsync(IdentityResult.Failed(new IdentityError {
                    Code = "ConcurrencyFailure",
                    Description = "internal"
                }));

            var result = await CreateService(userManager, emailManager, workflow, account)
                .RegisterAsync(new IdentityUser { Email = existing.Email }, "OwnerPassword!1", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.NotEqual("real-handle", result.Data.VerificationHandle);
            Assert.Equal(GenericRegistrationMessage, result.Data.Message);
            userManager.Verify(manager => manager.UpdateAsync(It.IsAny<IdentityUser>()), Times.Once);
        }

        [Fact]
        public async Task Register_ExistingPendingUser_NullUpdateResult_FailsClosed() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var existing = new IdentityUser {
                Email = "pending@example.com",
                UserName = "pending@example.com"
            };
            emailManager.Setup(manager => manager.FindByEmailAsync(existing.Email)).ReturnsAsync(existing);
            workflow.Setup(service => service.StartAsync(existing, VerificationPurpose.Registration, VerificationChannel.Email,
                    existing.Email, null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Success("real-handle", DateTimeOffset.UtcNow.AddMinutes(10)));

            var result = await CreateService(userManager, emailManager, workflow, account)
                .RegisterAsync(new IdentityUser { Email = existing.Email }, "OwnerPassword!1", TestContext.Current.CancellationToken);

            Assert.NotEqual("real-handle", result.Data.VerificationHandle);
        }

        [Fact]
        public async Task Register_ExistingPendingUser_UserNameTakenByAnotherAccount_KeepsOldNameButReplacesPassword() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var existing = new IdentityUser {
                Email = "pending@example.com",
                UserName = "old-name",
                PasswordHash = "attacker-hash"
            };
            var names = new List<string>();
            emailManager.Setup(manager => manager.FindByEmailAsync(existing.Email)).ReturnsAsync(existing);
            workflow.Setup(service => service.StartAsync(existing, VerificationPurpose.Registration, VerificationChannel.Email,
                    existing.Email, null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Success("real-handle", DateTimeOffset.UtcNow.AddMinutes(10)));
            userManager.SetupSequence(manager => manager.UpdateAsync(existing))
                .Returns(() => { names.Add(existing.UserName); return Task.FromResult(IdentityResult.Failed(new IdentityError { Code = "DuplicateUserName" })); })
                .Returns(() => { names.Add(existing.UserName); return Task.FromResult(IdentityResult.Success); });

            var result = await CreateService(userManager, emailManager, workflow, account)
                .RegisterAsync(new IdentityUser {
                    Email = existing.Email,
                    UserName = "taken-name"
                }, "OwnerPassword!1", TestContext.Current.CancellationToken);

            Assert.Equal("real-handle", result.Data.VerificationHandle);
            Assert.Equal(["taken-name", "old-name"], names);
            Assert.Equal("old-name", existing.UserName);
            Assert.Equal(PasswordVerificationResult.Success,
                new PasswordHasher<IdentityUser>().VerifyHashedPassword(existing, existing.PasswordHash, "OwnerPassword!1"));
        }

        [Fact]
        public async Task Register_ExistingPendingUser_ConfirmedMeanwhile_IsNotModified() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var existing = new IdentityUser {
                Email = "pending@example.com",
                UserName = "pending@example.com",
                PasswordHash = "owner-hash"
            };
            emailManager.Setup(manager => manager.FindByEmailAsync(existing.Email)).ReturnsAsync(existing);
            workflow.Setup(service => service.StartAsync(existing, VerificationPurpose.Registration, VerificationChannel.Email,
                    existing.Email, null, null, It.IsAny<CancellationToken>()))
                .Callback(() => existing.EmailConfirmed = true)
                .ReturnsAsync(VerificationOperationResult.Success("real-handle", DateTimeOffset.UtcNow.AddMinutes(10)));

            var result = await CreateService(userManager, emailManager, workflow, account)
                .RegisterAsync(new IdentityUser { Email = existing.Email }, "AttackerPassword!1", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.NotEqual("real-handle", result.Data.VerificationHandle);
            Assert.Equal("owner-hash", existing.PasswordHash);
            userManager.Verify(manager => manager.UpdateAsync(It.IsAny<IdentityUser>()), Times.Never);
        }

        [Fact]
        public async Task Register_ExistingPendingUser_WithTheCheckTurnedOff_StillRejectsAWeakPassword() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var existing = new IdentityUser {
                Email = "pending@example.com",
                PasswordHash = "owner-hash"
            };
            emailManager.Setup(manager => manager.FindByEmailAsync(existing.Email)).ReturnsAsync(existing);

            var result = await CreateService(userManager, emailManager, workflow, account, RejectingValidator(),
                    new VerificationOptions { ValidatePasswordBeforeAccountLookup = false })
                .RegisterAsync(new IdentityUser { Email = existing.Email }, "a", TestContext.Current.CancellationToken);

            Assert.False(result.Succeeded);
            Assert.Equal(ResultCode.BadRequest, result.Code);
            Assert.Equal("owner-hash", existing.PasswordHash);
            workflow.Verify(item => item.StartAsync(It.IsAny<IdentityUser>(), It.IsAny<VerificationPurpose>(), It.IsAny<VerificationChannel>(),
                It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
            userManager.Verify(manager => manager.UpdateAsync(It.IsAny<IdentityUser>()), Times.Never);
        }

        [Fact]
        public async Task Register_ExistingConfirmedUser_ReturnsGenericResponseWithoutSending() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var existing = new IdentityUser {
                Email = "confirmed@example.com",
                EmailConfirmed = true
            };
            emailManager.Setup(manager => manager.FindByEmailAsync(existing.Email)).ReturnsAsync(existing);

            var service = CreateService(userManager, emailManager, workflow, account);
            var result = await service.RegisterAsync(new IdentityUser { Email = existing.Email }, "Password!", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.False(string.IsNullOrWhiteSpace(result.Data.VerificationHandle));
            Assert.Equal(GenericRegistrationMessage, result.Data.Message);
            workflow.Verify(item => item.StartAsync(
                It.IsAny<IdentityUser>(), It.IsAny<VerificationPurpose>(), It.IsAny<VerificationChannel>(),
                It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task Register_PendingUserRateLimited_ReturnsGenericAcceptedContractWithoutChangingAccount() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var existing = new IdentityUser {
                Email = "pending@example.com",
                UserName = "original-name",
                PhoneNumber = "123",
                EmailConfirmed = false
            };
            emailManager.Setup(manager => manager.FindByEmailAsync(existing.Email)).ReturnsAsync(existing);
            workflow.Setup(service => service.StartAsync(existing, VerificationPurpose.Registration, VerificationChannel.Email,
                    existing.Email, null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Failure("VerificationRateLimited", "Internal limit detail"));

            var result = await CreateService(userManager, emailManager, workflow, account)
                .RegisterAsync(new IdentityUser {
                    Email = existing.Email,
                    UserName = "replacement-name"
                }, "ReplacementPassword!1", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.NotNull(result.Data);
            Assert.Equal(GenericRegistrationMessage, result.Data.Message);
            Assert.False(string.IsNullOrWhiteSpace(result.Data.VerificationHandle));
            Assert.Equal("original-name", existing.UserName);
            Assert.Equal("123", existing.PhoneNumber);
            Assert.False(existing.EmailConfirmed);
            Assert.Null(existing.PasswordHash);
            userManager.Verify(manager => manager.UpdateAsync(It.IsAny<IdentityUser>()), Times.Never);
            userManager.Verify(manager => manager.CreateAsync(It.IsAny<IdentityUser>(), It.IsAny<string>()), Times.Never);
            workflow.Verify(service => service.StartAsync(existing, VerificationPurpose.Registration, VerificationChannel.Email,
                existing.Email, null, null, It.IsAny<CancellationToken>()), Times.Once);
        }

        [Fact]
        public async Task Register_NonRateLimitVerificationFailure_RemainsFailure() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var user = new IdentityUser {
                Email = "new@example.com",
                UserName = "new@example.com"
            };
            emailManager.Setup(manager => manager.FindByEmailAsync(user.Email)).ReturnsAsync((IdentityUser)null);
            userManager.Setup(manager => manager.CreateAsync(user, "StrongPassword!1")).ReturnsAsync(IdentityResult.Success);
            workflow.Setup(service => service.StartAsync(user, VerificationPurpose.Registration, VerificationChannel.Email,
                    user.Email, null, null, It.IsAny<CancellationToken>()))
                .ReturnsAsync(VerificationOperationResult.Failure("VerificationStoreUnavailable", "Database unavailable"));

            var result = await CreateService(userManager, emailManager, workflow, account)
                .RegisterAsync(user, "StrongPassword!1", TestContext.Current.CancellationToken);

            Assert.False(result.Succeeded);
            Assert.Equal(ResultCode.BadRequest, result.Code);
            Assert.Contains(result.Errors!, error => error.Code == "VerificationStoreUnavailable");
        }

        [Theory]
        [InlineData("DuplicateEmail")]
        [InlineData("DuplicateUserName")]
        public async Task Register_ConcurrentDuplicateIdentifier_ReturnsGenericAcceptedContract(string code) {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var user = new IdentityUser {
                Email = "new@example.com",
                UserName = "new-user"
            };
            emailManager.Setup(manager => manager.FindByEmailAsync(user.Email)).ReturnsAsync((IdentityUser)null);
            userManager.Setup(manager => manager.CreateAsync(user, "StrongPassword!1"))
                .ReturnsAsync(IdentityResult.Failed(new IdentityError {
                    Code = code,
                    Description = "Sensitive identity detail"
                }));

            var service = CreateService(userManager, emailManager, workflow, account);
            var result = await service.RegisterAsync(user, "StrongPassword!1", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.NotNull(result.Data);
            Assert.Equal(GenericRegistrationMessage, result.Data.Message);
            Assert.False(string.IsNullOrWhiteSpace(result.Data.VerificationHandle));
            Assert.DoesNotContain("Sensitive identity detail", result.Errors?.Select(error => error.Description) ?? Array.Empty<string>());
            workflow.Verify(item => item.StartAsync(
                It.IsAny<IdentityUser>(), It.IsAny<VerificationPurpose>(), It.IsAny<VerificationChannel>(),
                It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task Register_SenderFails_ReturnsGenericResponseAndLogsWithoutCodeOrAddress(bool pendingAccount) {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var logger = new Mock<Microsoft.Extensions.Logging.ILogger<RegistrationService<IdentityUser, string>>>();
            logger.Setup(item => item.IsEnabled(It.IsAny<Microsoft.Extensions.Logging.LogLevel>())).Returns(true);
            var user = new IdentityUser {
                Email = "owner@example.com",
                UserName = "owner@example.com"
            };
            var existing = pendingAccount ? new IdentityUser {
                Email = user.Email,
                UserName = user.Email,
                PasswordHash = "old-hash"
            } : null;
            emailManager.Setup(manager => manager.FindByEmailAsync(user.Email)).ReturnsAsync(existing);
            userManager.Setup(manager => manager.CreateAsync(user, "StrongPassword!1")).ReturnsAsync(IdentityResult.Success);
            workflow.Setup(service => service.StartAsync(existing ?? user, VerificationPurpose.Registration, VerificationChannel.Email,
                    user.Email, null, null, It.IsAny<CancellationToken>()))
                .ThrowsAsync(new InvalidOperationException("SMTP down for owner@example.com"));

            var result = await CreateService(userManager, emailManager, workflow, account, logger: logger.Object)
                .RegisterAsync(user, "StrongPassword!1", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.Equal(GenericRegistrationMessage, result.Data.Message);
            Assert.False(string.IsNullOrWhiteSpace(result.Data.VerificationHandle));
            Assert.Null(result.Errors);
            userManager.Verify(manager => manager.UpdateAsync(It.IsAny<IdentityUser>()), Times.Never);
            if(existing != null)
                Assert.Equal("old-hash", existing.PasswordHash);
            logger.Verify(item => item.Log(Microsoft.Extensions.Logging.LogLevel.Error, It.IsAny<Microsoft.Extensions.Logging.EventId>(),
                It.Is<It.IsAnyType>((state, _) => !state.ToString()!.Contains("owner@example.com")),
                It.IsAny<InvalidOperationException>(), It.IsAny<Func<It.IsAnyType, Exception, string>>()), Times.Once);
        }

        [Fact]
        public async Task Register_CancellationBeforeCreateDoesNotPersistUser() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            using var cancellation = new CancellationTokenSource();
            cancellation.Cancel();

            var service = CreateService(userManager, emailManager, workflow, account);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.RegisterAsync(
                new IdentityUser { Email = "new@example.com" }, "StrongPassword!1", cancellation.Token));

            userManager.Verify(manager => manager.CreateAsync(It.IsAny<IdentityUser>(), It.IsAny<string>()), Times.Never);
            workflow.Verify(item => item.StartAsync(
                It.IsAny<IdentityUser>(), It.IsAny<VerificationPurpose>(), It.IsAny<VerificationChannel>(),
                It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task Register_CancellationDuringVerificationLeavesOnlyPendingUnconfirmedUser() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            using var cancellation = new CancellationTokenSource();
            var user = new IdentityUser {
                Email = "new@example.com",
                UserName = "new@example.com"
            };
            emailManager.Setup(manager => manager.FindByEmailAsync(user.Email)).ReturnsAsync((IdentityUser)null);
            userManager.Setup(manager => manager.CreateAsync(user, "StrongPassword!1")).ReturnsAsync(IdentityResult.Success);
            workflow.Setup(service => service.StartAsync(
                    user, VerificationPurpose.Registration, VerificationChannel.Email, user.Email,
                    null, null, It.IsAny<CancellationToken>()))
                .Callback(() => cancellation.Cancel())
                .ThrowsAsync(new OperationCanceledException(cancellation.Token));

            var service = CreateService(userManager, emailManager, workflow, account);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                service.RegisterAsync(user, "StrongPassword!1", cancellation.Token));

            Assert.False(user.EmailConfirmed);
            userManager.Verify(manager => manager.CreateAsync(user, "StrongPassword!1"), Times.Once);
            account.Verify(manager => manager.CompleteRegistrationAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task Register_WeakPassword_IsAnsweredTheSameForConfirmedPendingAndUnknownEmails() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            emailManager.Setup(manager => manager.FindByEmailAsync("confirmed@example.com"))
                .ReturnsAsync(new IdentityUser {
                    Email = "confirmed@example.com",
                    EmailConfirmed = true
                });
            emailManager.Setup(manager => manager.FindByEmailAsync("pending@example.com"))
                .ReturnsAsync(new IdentityUser {
                    Email = "pending@example.com",
                    EmailConfirmed = false
                });
            emailManager.Setup(manager => manager.FindByEmailAsync("unknown@example.com")).ReturnsAsync((IdentityUser)null);
            var service = CreateService(userManager, emailManager, workflow, account, RejectingValidator());

            var results = new List<Shared.Models.Result<RegistrationVerificationResponse>>();
            foreach(var email in new[] { "confirmed@example.com", "pending@example.com", "unknown@example.com" })
                results.Add(await service.RegisterAsync(new IdentityUser { Email = email }, "a", TestContext.Current.CancellationToken));

            foreach(var result in results) {
                Assert.False(result.Succeeded);
                Assert.Equal(Shared.Models.ResultCode.BadRequest, result.Code);
                Assert.Equal("PasswordTooShort", Assert.Single(result.Errors).Code);
            }
            // The answer comes before any lookup, creation or email.
            emailManager.Verify(manager => manager.FindByEmailAsync(It.IsAny<string>()), Times.Never);
            userManager.Verify(manager => manager.CreateAsync(It.IsAny<IdentityUser>(), It.IsAny<string>()), Times.Never);
            workflow.Verify(w => w.StartAsync(It.IsAny<IdentityUser>(), It.IsAny<VerificationPurpose>(), It.IsAny<VerificationChannel>(),
                It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task Register_ValidPassword_IsCheckedOnceAgainstTheCandidateAccount() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var validator = new Mock<IPasswordValidator<IdentityUser>>();
            validator.Setup(v => v.ValidateAsync(It.IsAny<UserManager<IdentityUser>>(), It.IsAny<IdentityUser>(), It.IsAny<string>()))
                .ReturnsAsync(IdentityResult.Success);
            emailManager.Setup(manager => manager.FindByEmailAsync("confirmed@example.com"))
                .ReturnsAsync(new IdentityUser {
                    Email = "confirmed@example.com",
                    EmailConfirmed = true
                });
            var candidate = new IdentityUser { Email = "confirmed@example.com" };

            var result = await CreateService(userManager, emailManager, workflow, account, validator.Object)
                .RegisterAsync(candidate, "StrongPassword!1", TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            validator.Verify(v => v.ValidateAsync(It.IsAny<UserManager<IdentityUser>>(),
                It.Is<IdentityUser>(u => u == candidate && u.UserName == "confirmed@example.com"), "StrongPassword!1"), Times.Once);
        }

        [Fact]
        public async Task Register_WithTheCheckTurnedOff_KeepsTheLegacyOrder() {
            var userManager = new Mock<IUserManager<IdentityUser>>();
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>();
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>();
            var account = new Mock<IUserAccountService<IdentityUser>>();
            var validator = RejectingValidator();
            emailManager.Setup(manager => manager.FindByEmailAsync("confirmed@example.com"))
                .ReturnsAsync(new IdentityUser {
                    Email = "confirmed@example.com",
                    EmailConfirmed = true
                });
            var service = CreateService(userManager, emailManager, workflow, account, validator,
                new VerificationOptions { ValidatePasswordBeforeAccountLookup = false });

            var result = await service.RegisterAsync(new IdentityUser { Email = "confirmed@example.com" }, "a", TestContext.Current.CancellationToken);

            // A registered email is accepted without looking at the password: this is the difference an attacker can observe.
            Assert.True(result.Succeeded);
            Mock.Get(validator).Verify(v => v.ValidateAsync(It.IsAny<UserManager<IdentityUser>>(), It.IsAny<IdentityUser>(), It.IsAny<string>()), Times.Never);
        }

        [Fact]
        public void Options_CheckThePasswordBeforeTheLookupByDefault() {
            Assert.True(new VerificationOptions().ValidatePasswordBeforeAccountLookup);
        }

        [Fact]
        public void Constructor_RequiresPasswordValidatorsAndTheIdentityManager() {
            var userManager = new Mock<IUserManager<IdentityUser>>().Object;
            var emailManager = new Mock<IUserEmailManager<IdentityUser>>().Object;
            var workflow = new Mock<IVerificationWorkflowService<IdentityUser, string>>().Object;
            var account = new Mock<IUserAccountService<IdentityUser>>().Object;
            var options = Options.Create(new VerificationOptions());

            Assert.Throws<ArgumentNullException>(() => new RegistrationService<IdentityUser, string>(
                userManager, emailManager, workflow, account, null, IdentityManager(), options));
            Assert.Throws<ArgumentNullException>(() => new RegistrationService<IdentityUser, string>(
                userManager, emailManager, workflow, account, [AcceptingValidator()], null, options));
        }

        private static RegistrationService<IdentityUser, string> CreateService(Mock<IUserManager<IdentityUser>> userManager,
                                                                               Mock<IUserEmailManager<IdentityUser>> emailManager,
                                                                               Mock<IVerificationWorkflowService<IdentityUser, string>> workflow,
                                                                               Mock<IUserAccountService<IdentityUser>> account,
                                                                               IPasswordValidator<IdentityUser> validator = null,
                                                                               VerificationOptions options = null,
                                                                               Microsoft.Extensions.Logging.ILogger<RegistrationService<IdentityUser, string>> logger = null) =>
            new(userManager.Object, emailManager.Object, workflow.Object, account.Object,
                [validator ?? AcceptingValidator()], IdentityManager(), Options.Create(options ?? new VerificationOptions()),
                logger: logger);

        private static UserManager<IdentityUser> IdentityManager() =>
            new Mock<UserManager<IdentityUser>>(
                Mock.Of<IUserStore<IdentityUser>>(), null, new PasswordHasher<IdentityUser>(), null, null, null, null, null, null).Object;

        private static IPasswordValidator<IdentityUser> AcceptingValidator() {
            var validator = new Mock<IPasswordValidator<IdentityUser>>();
            validator.Setup(v => v.ValidateAsync(It.IsAny<UserManager<IdentityUser>>(), It.IsAny<IdentityUser>(), It.IsAny<string>()))
                .ReturnsAsync(IdentityResult.Success);
            return validator.Object;
        }

        private static IPasswordValidator<IdentityUser> RejectingValidator() {
            var validator = new Mock<IPasswordValidator<IdentityUser>>();
            validator.Setup(v => v.ValidateAsync(It.IsAny<UserManager<IdentityUser>>(), It.IsAny<IdentityUser>(), It.IsAny<string>()))
                .ReturnsAsync(IdentityResult.Failed(new IdentityError {
                    Code = "PasswordTooShort",
                    Description = "Passwords must be at least 6 characters."
                }));
            return validator.Object;
        }

        private const string GenericRegistrationMessage = "If this email address can be registered, check your inbox for a verification message.";
    }
}
