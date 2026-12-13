using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Moq;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using RuntimeApps.Authentication.Features.RefreshTokens.Contracts;
using RuntimeApps.Authentication.Features.SessionRevocation.Services;
using RuntimeApps.Authentication.Identity.Contracts;
using System.Security.Claims;

namespace RuntimeApps.Authentication.Test {
    /// <summary>The events published by session revocation, and how the publisher attributes an actor.</summary>
    public class AuthenticationEventSessionRevocationTest {
        private readonly IdentityUser _user = new() {
            Id = "user-1",
            UserName = "alice"
        };
        private readonly Mock<IUserSecurityStampManager<IdentityUser>> _stamp = new();
        private readonly Mock<IRefreshTokenService<string>> _refresh = new();
        private readonly RecordingEventPublisher _events = new();
        private readonly List<string> _order = [];

        public AuthenticationEventSessionRevocationTest() {
            _stamp.Setup(s => s.UpdateSecurityStampAsync(_user)).Callback(() => _order.Add("stamp")).ReturnsAsync(IdentityResult.Success);
            _refresh.Setup(r => r.RevokeAllAsync("user-1", It.IsAny<CancellationToken>())).ReturnsAsync(2);
        }

        private SessionRevocationService<IdentityUser, string> Service() => new(_stamp.Object, _refresh.Object, _events);

        [Fact]
        public async Task RevokeAll_PublishesAllSessionsWithTheReason_AfterTheStampIsRotated() {
            _events.OnPublish = () => _order.Add("event");

            await Service().RevokeAllSessionsAsync(_user, SessionRevocationReasons.PasswordChanged, TestContext.Current.CancellationToken);

            var published = _events.Only<SessionsRevoked>();
            Assert.Equal(SessionRevocationScope.AllSessions, published.Scope);
            Assert.Equal(SessionRevocationReasons.PasswordChanged, published.Reason);
            Assert.Equal("user-1", published.SubjectUserId);
            Assert.Equal(["stamp", "event"], _order);
        }

        [Fact]
        public async Task InvalidateAccessTokens_PublishesAccessTokensOnly() {
            await Service().InvalidateAccessTokensAsync(_user, SessionRevocationReasons.RolesChanged, TestContext.Current.CancellationToken);

            var published = _events.Only<SessionsRevoked>();
            Assert.Equal(SessionRevocationScope.AccessTokensOnly, published.Scope);
            Assert.Equal(SessionRevocationReasons.RolesChanged, published.Reason);
            _refresh.Verify(r => r.RevokeAllAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        }

        [Fact]
        public async Task FailedStampRotation_ThrowsAndPublishesNothing() {
            _stamp.Setup(s => s.UpdateSecurityStampAsync(_user)).ReturnsAsync(IdentityResult.Failed());

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                Service().RevokeAllSessionsAsync(_user, SessionRevocationReasons.LogoutAll, TestContext.Current.CancellationToken));

            Assert.Empty(_events.Events);
        }

        [Fact]
        public async Task ABlankReason_IsRejected() {
            await Assert.ThrowsAnyAsync<ArgumentException>(() =>
                Service().RevokeAllSessionsAsync(_user, " ", TestContext.Current.CancellationToken));
            await Assert.ThrowsAnyAsync<ArgumentException>(() =>
                Service().InvalidateAccessTokensAsync(_user, null, TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task WithoutAPublisher_RevocationStillWorks() {
            await new SessionRevocationService<IdentityUser, string>(_stamp.Object, _refresh.Object)
                .RevokeAllSessionsAsync(_user, SessionRevocationReasons.LogoutAll, TestContext.Current.CancellationToken);

            _stamp.Verify(s => s.UpdateSecurityStampAsync(_user), Times.Once);
        }

        // ---- actor attribution in the real publisher ----

        private sealed class CapturingSink: IAuthenticationEventSink {
            public List<AuthenticationEvent> Events { get; } = [];
            public Task PublishAsync(AuthenticationEvent authenticationEvent, CancellationToken cancellationToken) {
                Events.Add(authenticationEvent);
                return Task.CompletedTask;
            }
        }

        private static async Task<AuthenticationEvent> PublishAs(string callerId, AuthenticationEvent authenticationEvent) {
            var context = new DefaultHttpContext();
            if(callerId != null)
                context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, callerId)], "test"));
            var sink = new CapturingSink();
            var publisher = new AuthenticationEventPublisher([sink],
                Microsoft.Extensions.Options.Options.Create(new AuthenticationEventOptions()),
                httpContextAccessor: new HttpContextAccessor { HttpContext = context });
            await publisher.PublishAsync(authenticationEvent);
            return Assert.Single(sink.Events);
        }

        [Fact]
        public async Task Publisher_AttributesTheSignedInCaller_WhenItIsNotTheSubject() {
            var published = await PublishAs("admin-1", new SessionsRevoked(SessionRevocationScope.AllSessions, "administrator_revoked") { SubjectUserId = "user-1" });

            Assert.Equal("admin-1", published.ActorUserId);
            Assert.Equal("user-1", published.SubjectUserId);
        }

        [Fact]
        public async Task Publisher_LeavesTheActorEmpty_WhenTheCallerActsOnTheirOwnAccount() {
            var published = await PublishAs("user-1", new PasswordChanged() { SubjectUserId = "user-1" });

            Assert.Null(published.ActorUserId);
        }

        [Fact]
        public async Task Publisher_LeavesTheActorEmpty_ForAnAnonymousRequest() {
            var published = await PublishAs(null, new LoginFailed(AuthenticationMethod.Password, LoginFailureReasons.InvalidCredentials));

            Assert.Null(published.ActorUserId);
        }

        [Fact]
        public async Task Publisher_KeepsAnActorTheCallerSetExplicitly() {
            var published = await PublishAs("admin-1", new PasswordChanged {
                SubjectUserId = "user-1",
                ActorUserId = "support-7"
            });

            Assert.Equal("support-7", published.ActorUserId);
        }
    }
}
