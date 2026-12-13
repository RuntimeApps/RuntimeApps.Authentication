using Microsoft.AspNetCore.Identity;
using RuntimeApps.Authentication.Features.AccountStatus.Services;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.TwoFactor.Services;
using RuntimeApps.Authentication.Features.Verification.Models;

namespace RuntimeApps.Authentication.Test {
    /// <summary>The events the second login step publishes, using the real challenge store and service.</summary>
    public class AuthenticationEventTwoFactorFlowTest {
        private static TwoFactorLoginService<IdentityUser<int>, int> ServiceWith(TwoFactorLoginHarness h, RecordingEventPublisher events) =>
            new(h.Store, [h.Authenticator, h.Email], Microsoft.Extensions.Options.Options.Create(h.Options), h.Clock,
                h.Users.Object, h.Lockout.Object,
                new DefaultAccountStatusPolicy<IdentityUser<int>, int>(h.Lockout.Object, h.Logins.Object, h.SignIn.Object,
                    Microsoft.Extensions.Options.Options.Create(new VerificationOptions())),
                h.Issuer.Object, h.TwoFactor.Object, new TwoFactorCodeHasher(), events);

        [Fact]
        public async Task ValidCode_PublishesLoginSucceededWithTheMethod_AndNoCode() {
            await using var h = await TwoFactorLoginHarness.CreateAsync();
            var events = new RecordingEventPublisher();
            var challenge = await h.StartChallengeAsync();

            var result = await ServiceWith(h, events).CompleteAsync(challenge, "authenticator", "123456", h.Token);

            Assert.True(result.Succeeded);
            var published = events.Only<LoginSucceeded>();
            Assert.Equal(AuthenticationMethod.TwoFactor, published.Method);
            Assert.Equal("authenticator", published.SecondFactorMethod);
            Assert.Equal("7", published.SubjectUserId);
            var serialized = events.Serialized();
            Assert.DoesNotContain("123456", serialized);
            Assert.DoesNotContain(challenge, serialized);
            Assert.DoesNotContain("access-token", serialized);
        }

        [Fact]
        public async Task WrongCode_PublishesInvalidSecondFactor_WithoutTheSubmittedCode() {
            await using var h = await TwoFactorLoginHarness.CreateAsync();
            var events = new RecordingEventPublisher();
            var challenge = await h.StartChallengeAsync();

            var result = await ServiceWith(h, events).CompleteAsync(challenge, "authenticator", "999000", h.Token);

            Assert.False(result.Succeeded);
            Assert.Equal(["AuthenticationFailed"], result.Errors.Select(error => error.Code).ToArray());
            var published = events.Only<LoginFailed>();
            Assert.Equal(AuthenticationMethod.TwoFactor, published.Method);
            Assert.Equal(LoginFailureReasons.InvalidSecondFactor, published.Reason);
            Assert.Equal("authenticator", published.SecondFactorMethod);
            Assert.Equal("7", published.SubjectUserId);
            Assert.DoesNotContain("999000", events.Serialized());
            Assert.DoesNotContain(challenge, events.Serialized());
        }

        [Fact]
        public async Task UnknownMethodName_IsNeverRecorded() {
            await using var h = await TwoFactorLoginHarness.CreateAsync();
            var events = new RecordingEventPublisher();
            var challenge = await h.StartChallengeAsync();

            await ServiceWith(h, events).CompleteAsync(challenge, "attacker-method", "123456", h.Token);

            var published = events.Only<LoginFailed>();
            Assert.Equal(LoginFailureReasons.InvalidSecondFactor, published.Reason);
            Assert.Null(published.SecondFactorMethod);
            Assert.DoesNotContain("attacker-method", events.Serialized());
        }

        [Fact]
        public async Task UnknownChallenge_PublishesInvalidChallengeWithoutSubject() {
            await using var h = await TwoFactorLoginHarness.CreateAsync();
            var events = new RecordingEventPublisher();

            var result = await ServiceWith(h, events).CompleteAsync("not-a-real-challenge", "authenticator", "123456", h.Token);

            Assert.False(result.Succeeded);
            var published = events.Only<LoginFailed>();
            Assert.Equal(LoginFailureReasons.InvalidChallenge, published.Reason);
            Assert.Null(published.SubjectUserId);
            Assert.DoesNotContain("not-a-real-challenge", events.Serialized());
        }

        [Fact]
        public async Task LockedOutAccount_PublishesAccountDenied_AndIssuesNoSession() {
            await using var h = await TwoFactorLoginHarness.CreateAsync();
            var events = new RecordingEventPublisher();
            var challenge = await h.StartChallengeAsync();
            h.LockedOut = true;

            var result = await ServiceWith(h, events).CompleteAsync(challenge, "authenticator", "123456", h.Token);

            Assert.False(result.Succeeded);
            Assert.Equal(LoginFailureReasons.AccountDenied, events.Only<LoginFailed>().Reason);
            h.VerifyNoSessionWasIssued();
        }

        [Fact]
        public async Task ReusedChallenge_PublishesAFailureTheSecondTime() {
            await using var h = await TwoFactorLoginHarness.CreateAsync();
            var events = new RecordingEventPublisher();
            var service = ServiceWith(h, events);
            var challenge = await h.StartChallengeAsync();

            await service.CompleteAsync(challenge, "authenticator", "123456", h.Token);
            await service.CompleteAsync(challenge, "authenticator", "123456", h.Token);

            Assert.Equal(2, events.Events.Count);
            Assert.IsType<LoginSucceeded>(events.Events[0]);
            Assert.Equal(LoginFailureReasons.InvalidChallenge, Assert.IsType<LoginFailed>(events.Events[1]).Reason);
        }
    }
}
