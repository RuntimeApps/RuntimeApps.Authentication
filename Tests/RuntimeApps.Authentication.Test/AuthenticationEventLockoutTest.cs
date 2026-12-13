using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Identity;

namespace RuntimeApps.Authentication.Test {
    /// <summary>The lockout hook in <see cref="RuntimeAppsUserManager{TUser}"/> publishes once, when a failure starts a lockout.</summary>
    public class AuthenticationEventLockoutTest {
        private readonly IdentityUser _user = new() {
            Id = "user-1",
            UserName = "alice"
        };
        private DateTimeOffset? _lockoutEnd;
        private int _failed;

        private RuntimeAppsUserManager<IdentityUser> Manager(IServiceProvider services) {
            var store = new Mock<IUserStore<IdentityUser>>();
            store.Setup(s => s.GetUserIdAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>())).ReturnsAsync(_user.Id);
            store.Setup(s => s.GetUserNameAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>())).ReturnsAsync(_user.UserName);
            store.Setup(s => s.UpdateAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>())).ReturnsAsync(IdentityResult.Success);
            var lockout = store.As<IUserLockoutStore<IdentityUser>>();
            lockout.Setup(s => s.GetLockoutEndDateAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()))
                .Returns(() => Task.FromResult(_lockoutEnd));
            lockout.Setup(s => s.IncrementAccessFailedCountAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()))
                .Returns(() => Task.FromResult(++_failed));
            lockout.Setup(s => s.ResetAccessFailedCountAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()))
                .Returns(() => { _failed = 0; return Task.CompletedTask; });
            lockout.Setup(s => s.SetLockoutEndDateAsync(It.IsAny<IdentityUser>(), It.IsAny<DateTimeOffset?>(), It.IsAny<CancellationToken>()))
                .Returns<IdentityUser, DateTimeOffset?, CancellationToken>((_, end, _) => { _lockoutEnd = end; return Task.CompletedTask; });
            var options = new IdentityOptions();
            options.Lockout.MaxFailedAccessAttempts = 3;
            return new RuntimeAppsUserManager<IdentityUser>(store.Object, Microsoft.Extensions.Options.Options.Create(options),
                new PasswordHasher<IdentityUser>(), Array.Empty<IUserValidator<IdentityUser>>(),
                Array.Empty<IPasswordValidator<IdentityUser>>(), new UpperInvariantLookupNormalizer(), new IdentityErrorDescriber(),
                services, NullLogger<UserManager<IdentityUser>>.Instance);
        }

        private static IServiceProvider WithPublisher(RecordingEventPublisher events) =>
            new ServiceCollection().AddSingleton<IAuthenticationEventPublisher>(events).BuildServiceProvider();

        [Fact]
        public async Task OnlyTheFailureThatStartsTheLockout_PublishesAccountLockedOut() {
            var events = new RecordingEventPublisher();
            var manager = Manager(WithPublisher(events));

            await manager.AccessFailedAsync(_user);
            await manager.AccessFailedAsync(_user);
            Assert.Empty(events.Events);

            var result = await manager.AccessFailedAsync(_user);

            Assert.True(result.Succeeded);
            var published = events.Only<AccountLockedOut>();
            Assert.Equal(AuthenticationEventOutcome.Failure, published.Outcome);
            Assert.Equal(_user.Id, published.SubjectUserId);
            Assert.Equal(_lockoutEnd, published.LockoutEnd);
            Assert.True(published.LockoutEnd > DateTimeOffset.UtcNow);
        }

        [Fact]
        public async Task FailuresWhileAlreadyLockedOut_DoNotPublishAgain() {
            var events = new RecordingEventPublisher();
            var manager = Manager(WithPublisher(events));
            for(var i = 0; i < 3; i++)
                await manager.AccessFailedAsync(_user);

            for(var i = 0; i < 4; i++)
                await manager.AccessFailedAsync(_user);

            Assert.Single(events.Events);
        }

        [Fact]
        public async Task WithoutAPublisher_LockoutStillWorks() {
            var manager = Manager(new ServiceCollection().BuildServiceProvider());

            for(var i = 0; i < 3; i++)
                await manager.AccessFailedAsync(_user);

            Assert.True(_lockoutEnd > DateTimeOffset.UtcNow);
        }
    }
}
