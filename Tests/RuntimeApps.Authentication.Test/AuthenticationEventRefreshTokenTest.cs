using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.Features.AccountStatus.Contracts;
using RuntimeApps.Authentication.Features.AccountStatus.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.RefreshTokens.Models;
using RuntimeApps.Authentication.Features.RefreshTokens.Services;
using RuntimeApps.Authentication.Identity.Contracts;

namespace RuntimeApps.Authentication.Test {
    /// <summary>Reuse detection, logout and account-status denial on the refresh path, with the real service and an in-memory store.</summary>
    public class AuthenticationEventRefreshTokenTest {
        private readonly RefreshTokenServiceTest.InMemoryRefreshTokenStore<string> _store = new();
        private readonly RefreshTokenServiceTest.MutableTimeProvider _time = new(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        private readonly Mock<IUserManager<IdentityUser>> _users = new();
        private readonly Mock<IAccountStatusPolicy<IdentityUser>> _policy = new();
        private readonly IdentityUser _user = new() {
            Id = "user-1",
            EmailConfirmed = true
        };
        private readonly RecordingEventPublisher _events = new();
        private AccountStatusResult _status = AccountStatusResult.Allowed;

        public AuthenticationEventRefreshTokenTest() {
            _users.Setup(u => u.FindByIdAsync("user-1")).ReturnsAsync(() => _user);
            _policy.Setup(p => p.EvaluateAsync(It.IsAny<IdentityUser>(), It.IsAny<AccountStatusPurpose>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(() => _status);
        }

        private RefreshTokenService<IdentityUser, string> Service(bool revokeFamilyOnReuse = true) =>
            new(_store, _users.Object, _policy.Object,
                Options.Create(new RefreshTokenOptions { RevokeFamilyOnReuse = revokeFamilyOnReuse }), _time, _events);

        private static CancellationToken Token => TestContext.Current.CancellationToken;

        [Fact]
        public async Task ReusingARotatedToken_PublishesReuseDetectedAndTheRevocation_WithoutAnyToken() {
            var service = Service();
            var first = await service.CreateSessionAsync("user-1", cancellationToken: Token);
            var second = await service.RotateAsync(first.RefreshToken, Token);

            Assert.Null(await service.RotateAsync(first.RefreshToken, Token));

            var reuse = Assert.IsType<RefreshTokenReuseDetected>(events(0));
            Assert.Equal(first.SessionId, reuse.SessionId);
            Assert.True(reuse.FamilyRevoked);
            Assert.Equal(AuthenticationEventOutcome.Failure, reuse.Outcome);
            Assert.Equal("user-1", reuse.SubjectUserId);
            var revoked = Assert.IsType<SessionsRevoked>(events(1));
            Assert.Equal(SessionRevocationScope.SingleSession, revoked.Scope);
            Assert.Equal(SessionRevocationReasons.RefreshTokenReuse, revoked.Reason);
            Assert.Equal(first.SessionId, revoked.SessionId);
            Assert.Equal(2, _events.Events.Count);
            Assert.DoesNotContain(first.RefreshToken, _events.Serialized());
            Assert.DoesNotContain(second.RefreshToken, _events.Serialized());
        }

        [Fact]
        public async Task ReuseWithFamilyRevocationOff_ReportsItWasNotRevoked_AndPublishesNoRevocation() {
            var service = Service(revokeFamilyOnReuse: false);
            var first = await service.CreateSessionAsync("user-1", cancellationToken: Token);
            await service.RotateAsync(first.RefreshToken, Token);

            await service.RotateAsync(first.RefreshToken, Token);

            Assert.False(_events.Only<RefreshTokenReuseDetected>().FamilyRevoked);
        }

        [Fact]
        public async Task ATokenRevokedByLogout_ComesBackWithoutAReuseEvent() {
            var service = Service();
            var first = await service.CreateSessionAsync("user-1", cancellationToken: Token);
            await service.RevokeSessionAsync(first.RefreshToken, Token);
            var afterLogout = _events.Events.Count;

            Assert.Null(await service.RotateAsync(first.RefreshToken, Token));

            // A stale token after logout is not a theft signal.
            Assert.Equal(afterLogout, _events.Events.Count);
        }

        [Fact]
        public async Task UnknownToken_PublishesNothing() {
            Assert.Null(await Service().RotateAsync("no-such-token-VALUE", Token));

            Assert.Empty(_events.Events);
        }

        [Fact]
        public async Task Logout_PublishesSingleSessionRevocation_AndReturnsTheSessionId() {
            var service = Service();
            var session = await service.CreateSessionAsync("user-1", cancellationToken: Token);

            var ended = await service.RevokeSessionAsync(session.RefreshToken, Token);

            Assert.Equal(session.SessionId, ended);
            var published = _events.Only<SessionsRevoked>();
            Assert.Equal(SessionRevocationScope.SingleSession, published.Scope);
            Assert.Equal(SessionRevocationReasons.Logout, published.Reason);
            Assert.Equal(session.SessionId, published.SessionId);
            Assert.Equal("user-1", published.SubjectUserId);
            Assert.DoesNotContain(session.RefreshToken, _events.Serialized());
            Assert.All(_store.Tokens, token => Assert.NotNull(token.RevokedAt));
        }

        [Fact]
        public async Task Logout_WithAnUnknownOrBlankToken_PublishesNothing() {
            var service = Service();

            Assert.Null(await service.RevokeSessionAsync("no-such-token-VALUE", Token));
            Assert.Null(await service.RevokeSessionAsync(" ", Token));

            Assert.Empty(_events.Events);
        }

        [Fact]
        public async Task PlainRevoke_IsInternalCleanup_AndPublishesNothing() {
            var service = Service();
            var session = await service.CreateSessionAsync("user-1", cancellationToken: Token);

            Assert.True(await service.RevokeAsync(session.RefreshToken, Token));

            Assert.Empty(_events.Events);
        }

        [Fact]
        public async Task TemporaryDenial_PublishesAccountStatusDenied_AndLeavesTheSessionAlone() {
            var service = Service();
            var first = await service.CreateSessionAsync("user-1", cancellationToken: Token);
            _status = AccountStatusResult.Temporary("locked");

            Assert.Null(await service.RotateAsync(first.RefreshToken, Token));

            var denied = _events.Only<AccountStatusDenied>();
            Assert.Equal(AccountStatusPurpose.Refresh, denied.Purpose);
            Assert.Equal(AccountStatusOutcome.Temporary, denied.Status);
            Assert.Equal("locked", denied.StatusReason);
            Assert.Equal("user-1", denied.SubjectUserId);
            Assert.All(_store.Tokens, token => Assert.Null(token.RevokedAt));
        }

        [Fact]
        public async Task PermanentDenial_PublishesTheDenial_ThenTheRevocationOfEverySession() {
            var service = Service();
            var first = await service.CreateSessionAsync("user-1", cancellationToken: Token);
            _status = AccountStatusResult.Permanent("suspended");

            Assert.Null(await service.RotateAsync(first.RefreshToken, Token));

            var denied = Assert.IsType<AccountStatusDenied>(events(0));
            Assert.Equal(AccountStatusOutcome.Permanent, denied.Status);
            Assert.Equal("suspended", denied.StatusReason);
            var revoked = Assert.IsType<SessionsRevoked>(events(1));
            Assert.Equal(SessionRevocationScope.AllSessions, revoked.Scope);
            Assert.Equal(SessionRevocationReasons.AccountDenied, revoked.Reason);
            Assert.Equal(2, _events.Events.Count);
        }

        private AuthenticationEvent events(int index) => _events.Events[index];
    }
}
