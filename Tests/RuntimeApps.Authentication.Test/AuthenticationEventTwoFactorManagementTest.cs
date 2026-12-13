using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.TwoFactor.Models;

namespace RuntimeApps.Authentication.Test {
    /// <summary>The events published when two-factor authentication is managed, over the real service and challenge store.</summary>
    public class AuthenticationEventTwoFactorManagementTest {
        [Fact]
        public async Task ConfirmingTheFirstMethod_PublishesTwoFactorEnabled_WithTheSubject_AndNoCode() {
            await using var h = await TwoFactorManagementHarness.CreateAsync();

            Assert.True((await h.Service.ConfirmSetupAsync(h.User, "authenticator", "123456", h.Token)).Succeeded);

            var published = h.Events.Only<TwoFactorEnabled>();
            Assert.Equal("authenticator", published.Method);
            Assert.Equal("7", published.SubjectUserId);
            Assert.DoesNotContain("123456", h.Events.Serialized());
        }

        [Fact]
        public async Task AddingADeliveryMethod_ToAnAccountWithTwoFactorOn_PublishesTwoFactorMethodEnrolled() {
            await using var h = await TwoFactorManagementHarness.CreateAsync();
            h.Enabled = true;

            Assert.True((await h.Service.ConfirmSetupAsync(h.User, "sms", "654321", h.Token)).Succeeded);

            var published = h.Events.Only<TwoFactorMethodEnrolled>();
            Assert.Equal("sms", published.Method);
            Assert.Equal("7", published.SubjectUserId);
            Assert.DoesNotContain("654321", h.Events.Serialized());
        }

        [Fact]
        public async Task ConfirmingWithAWrongCode_PublishesNothing() {
            await using var h = await TwoFactorManagementHarness.CreateAsync();

            Assert.False((await h.Service.ConfirmSetupAsync(h.User, "authenticator", "999999", h.Token)).Succeeded);

            Assert.Empty(h.Events.Events);
        }

        [Fact]
        public async Task Disabling_PublishesTwoFactorDisabled_AndNothingWhenTheProofIsMissing() {
            await using var h = await TwoFactorManagementHarness.CreateAsync();
            h.Enabled = true;
            h.Authenticator.Enrolled = true;
            var request = new TwoFactorDisableModel {
                CurrentPassword = "password-VALUE",
                Method = "authenticator",
                Code = "123456"
            };

            h.Reauthenticated = false;
            Assert.False((await h.Service.DisableAsync(h.User, request, h.Token)).Succeeded);
            Assert.Empty(h.Events.Events);

            h.Reauthenticated = true;
            Assert.True((await h.Service.DisableAsync(h.User, request, h.Token)).Succeeded);

            var published = h.Events.Only<TwoFactorDisabled>();
            Assert.Equal("authenticator", published.Method);
            Assert.Equal("7", published.SubjectUserId);
            Assert.DoesNotContain("password-VALUE", h.Events.Serialized());
            Assert.DoesNotContain("123456", h.Events.Serialized());
        }

        [Fact]
        public async Task Reset_PublishesTwoFactorReset_ForTheSubject() {
            await using var h = await TwoFactorManagementHarness.CreateAsync();
            h.Enabled = true;

            Assert.True((await h.Service.ResetAsync(h.User, h.Token)).Succeeded);

            Assert.Equal("7", h.Events.Only<TwoFactorReset>().SubjectUserId);
            Assert.False(h.Enabled);
        }
    }
}
