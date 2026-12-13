using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using RuntimeApps.Authentication.Endpoints.Account;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.ExternalLogin.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using System.Security.Claims;

namespace RuntimeApps.Authentication.Test {
    /// <summary>The events published by the password change and password add endpoints.</summary>
    public sealed class AuthenticationEventPasswordEndpointTest {
        private const string ChangeBody = "{\"CurrentPassword\":\"old-VALUE\",\"NewPassword\":\"Passw0rd!-VALUE\"}";
        private const string AddBody = "{\"Password\":\"Passw0rd!-VALUE\"}";

        private readonly IdentityUser<int> _user = new() {
            Id = 42,
            UserName = "alice"
        };
        private readonly Mock<IUserManager<IdentityUser<int>>> _users = new();
        private readonly Mock<IUserPasswordManager<IdentityUser<int>>> _passwords = new();
        private readonly RecordingEventPublisher _events = new();

        private EndpointTestHarness CreateHost() {
            _users.Setup(u => u.GetUserAsync(It.IsAny<ClaimsPrincipal>())).ReturnsAsync(_user);
            return EndpointTestHarness.Create(services => {
                services.AddSingleton(_users.Object);
                services.AddSingleton(_passwords.Object);
                services.AddSingleton(Mock.Of<IUserAccountService<IdentityUser<int>>>());
                services.AddSingleton(Mock.Of<IExternalLoginService<IdentityUser<int>>>());
                services.AddSingleton(Mock.Of<IUserMapper<IdentityUser<int>, Dto>>());
                services.AddSingleton(Mock.Of<IExternalLoginProvider<IdentityUser<int>>>());
                services.AddSingleton<IAuthenticationEventPublisher>(_events);
            }, routes => routes.MapAccountManagementApi<IdentityUser<int>, Dto, int>());
        }

        [Fact]
        public async Task ChangingThePassword_PublishesPasswordChanged_WithoutAnyPassword() {
            _passwords.Setup(p => p.ChangePasswordAsync(_user, "old-VALUE", "Passw0rd!-VALUE")).ReturnsAsync(IdentityResult.Success);
            using var host = CreateHost();

            var response = await host.Send("password/change", ChangeBody, userId: "42");

            Assert.Equal(StatusCodes.Status200OK, response.Status);
            Assert.Equal("42", _events.Only<PasswordChanged>().SubjectUserId);
            Assert.DoesNotContain("-VALUE", _events.Serialized());
        }

        [Fact]
        public async Task ARejectedPasswordChange_PublishesNothing() {
            _passwords.Setup(p => p.ChangePasswordAsync(_user, It.IsAny<string>(), It.IsAny<string>()))
                .ReturnsAsync(IdentityResult.Failed(new IdentityError { Code = "PasswordMismatch" }));
            using var host = CreateHost();

            var response = await host.Send("password/change", ChangeBody, userId: "42");

            Assert.NotEqual(StatusCodes.Status200OK, response.Status);
            Assert.Empty(_events.Events);
        }

        [Fact]
        public async Task AddingAPassword_PublishesPasswordAdded_WithoutThePassword() {
            _passwords.Setup(p => p.AddPasswordAsync(_user, "Passw0rd!-VALUE")).ReturnsAsync(IdentityResult.Success);
            using var host = CreateHost();

            var response = await host.Send("password", AddBody, userId: "42");

            Assert.Equal(StatusCodes.Status200OK, response.Status);
            Assert.Equal("42", _events.Only<PasswordAdded>().SubjectUserId);
            Assert.DoesNotContain("-VALUE", _events.Serialized());
        }

        public sealed class Dto { }
    }
}
