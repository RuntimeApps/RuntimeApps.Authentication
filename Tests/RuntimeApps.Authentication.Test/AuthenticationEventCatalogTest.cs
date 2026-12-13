using RuntimeApps.Authentication.Features.AccountStatus.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.EmailChange.Models;
using RuntimeApps.Authentication.Features.Verification.Models;
using System.Reflection;
using System.Text.RegularExpressions;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// Sensitive material is excluded by design, so these tests inspect the shape of every event type instead of trusting each
    /// call site: a new event, or a new field on one, fails here until it fits the rules.
    /// </summary>
    public class AuthenticationEventCatalogTest {
        private static readonly Type[] EventTypes = typeof(AuthenticationEvent).Assembly.GetTypes()
            .Where(type => type.IsClass && !type.IsAbstract && typeof(AuthenticationEvent).IsAssignableFrom(type))
            .OrderBy(type => type.Name)
            .ToArray();

        // One sample of every event the library defines. Adding an event type without adding it here fails the first test.
        private static AuthenticationEvent[] Samples() => [
            new LoginSucceeded(AuthenticationMethod.Password),
            new LoginFailed(AuthenticationMethod.Password, LoginFailureReasons.InvalidCredentials),
            new UserRegistered(),
            new VerificationStarted(VerificationPurpose.Registration, VerificationChannel.Email),
            new VerificationSucceeded(VerificationPurpose.Registration, VerificationChannel.Email),
            new VerificationFailed(VerificationPurpose.Registration, VerificationChannel.Email, VerificationErrorCodes.InvalidCode),
            new PasswordChanged(),
            new PasswordAdded(),
            new PasswordReset(),
            new EmailChanged(EmailChangeInitiator.User),
            new TwoFactorEnabled("authenticator"),
            new TwoFactorDisabled("authenticator"),
            new TwoFactorMethodEnrolled("email"),
            new TwoFactorReset(),
            new ExternalLoginLinked("google", LinkedDuringLogin: false, UnconfirmedAccountNeutralized: false),
            new ExternalLoginUnlinked("google"),
            new RefreshTokenReuseDetected(Guid.NewGuid(), FamilyRevoked: true),
            new SessionsRevoked(SessionRevocationScope.AllSessions, SessionRevocationReasons.LogoutAll),
            new AccountLockedOut(),
            new AccountStatusDenied(AccountStatusPurpose.Refresh, AccountStatusOutcome.Permanent, "disabled"),
            new RoleAssigned("Administrator"),
            new RoleRemoved("Administrator"),
            new ClaimAdded("department"),
            new ClaimRemoved("department"),
        ];

        private static readonly string[] FailureEvents = [
            nameof(LoginFailed), nameof(VerificationFailed), nameof(RefreshTokenReuseDetected), nameof(AccountLockedOut), nameof(AccountStatusDenied)
        ];

        // Words that identify secrets or personal input. No event property may be named after one of them.
        private static readonly Regex ForbiddenPropertyName = new(
            "password|token|secret|credential|handle|email|user_?name|phone|recovery|authenticator|code$",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        [Fact]
        public void EveryEventTypeHasASample_AndOnlyOne() {
            var sampled = Samples().Select(sample => sample.GetType().Name).OrderBy(name => name).ToArray();

            Assert.NotEmpty(EventTypes);
            Assert.Equal(EventTypes.Select(type => type.Name), sampled);
        }

        [Fact]
        public void EveryEventTypeIsSealed() {
            foreach(var type in EventTypes)
                Assert.True(type.IsSealed, $"{type.Name} must be sealed so its shape cannot be widened by a subclass.");
        }

        [Fact]
        public void EventFieldsAreLimitedToSafeTypes() {
            foreach(var type in EventTypes) {
                foreach(var property in type.GetProperties(BindingFlags.Public | BindingFlags.Instance)) {
                    Assert.True(IsAllowedType(property.PropertyType),
                        $"{type.Name}.{property.Name} is a {property.PropertyType}. Events may hold only strings, booleans, numbers, ids, times and enums, never an object, a collection or an exception.");
                }
            }
        }

        [Fact]
        public void NoEventFieldIsNamedAfterASecretOrPersonalInput() {
            foreach(var type in EventTypes) {
                foreach(var property in type.GetProperties(BindingFlags.Public | BindingFlags.Instance)) {
                    Assert.False(ForbiddenPropertyName.IsMatch(property.Name),
                        $"{type.Name}.{property.Name} looks like a secret or personal input. Events carry ids, enums and fixed reasons only.");
                }
            }
        }

        [Fact]
        public void TheEnvelopeIsExactlyTheDocumentedFields() {
            var envelope = typeof(AuthenticationEvent).GetProperties(BindingFlags.Public | BindingFlags.Instance)
                .Select(property => property.Name)
                .OrderBy(name => name, StringComparer.Ordinal)
                .ToArray();
            string[] documented = ["ActorUserId", "ClientAddress", "CorrelationId", "EventId", "Name", "OccurredAt", "Outcome", "SubjectUserId"];

            Assert.Equal(documented, envelope);
        }

        [Fact]
        public void EventNamesAreStableUniqueAndMatchTheNamesClass() {
            var names = Samples().Select(sample => sample.Name).ToArray();
            var declared = typeof(AuthenticationEventNames).GetFields(BindingFlags.Public | BindingFlags.Static)
                .Where(field => field.IsLiteral)
                .Select(field => (string)field.GetRawConstantValue())
                .ToArray();

            Assert.Equal(names.Length, names.Distinct().Count());
            Assert.Equal(declared.OrderBy(name => name), names.OrderBy(name => name));
            foreach(var name in names)
                Assert.Matches("^[a-z]+(_[a-z]+)*\\.[a-z]+(_[a-z]+)*$", name);
        }

        [Fact]
        public void OnlyRefusalsAreFailures() {
            foreach(var sample in Samples()) {
                var expected = FailureEvents.Contains(sample.GetType().Name) ? AuthenticationEventOutcome.Failure : AuthenticationEventOutcome.Success;
                Assert.True(expected == sample.Outcome, $"{sample.GetType().Name} should be {expected}.");
            }
        }

        [Theory]
        [InlineData(typeof(LoginFailureReasons))]
        [InlineData(typeof(SessionRevocationReasons))]
        public void ReasonConstantsAreUniqueLowerSnakeCase(Type holder) {
            var values = holder.GetFields(BindingFlags.Public | BindingFlags.Static)
                .Where(field => field.IsLiteral)
                .Select(field => (string)field.GetRawConstantValue())
                .ToArray();

            Assert.NotEmpty(values);
            Assert.Equal(values.Length, values.Distinct().Count());
            foreach(var value in values)
                Assert.Matches("^[a-z]+(_[a-z]+)*$", value);
        }

        [Fact]
        public void ABaseEventNeedsAName() {
            Assert.Throws<ArgumentException>(() => new NamelessEvent(" "));
            Assert.Throws<ArgumentNullException>(() => new NamelessEvent(null));
        }

        private static bool IsAllowedType(Type type) {
            type = Nullable.GetUnderlyingType(type) ?? type;
            return type.IsEnum || type == typeof(string) || type == typeof(bool) || type == typeof(int) ||
                   type == typeof(long) || type == typeof(Guid) || type == typeof(DateTimeOffset);
        }

        private sealed record NamelessEvent(string EventName): AuthenticationEvent(EventName);
    }
}
