using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using System.Globalization;

namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Services {
    /// <summary>Library-internal helpers so a service with an optional publisher publishes in one line.</summary>
    internal static class AuthenticationEventPublishing {
        /// <summary>Publishes the event about the given account. Does nothing when no publisher is registered.</summary>
        /// <param name="subjectId">The account's key of any type, or null when no account is involved.</param>
        public static Task PublishForAsync(this IAuthenticationEventPublisher publisher, AuthenticationEvent authenticationEvent, object subjectId = null) {
            if(publisher == null)
                return Task.CompletedTask;
            var subject = subjectId == null ? null : Convert.ToString(subjectId, CultureInfo.InvariantCulture);
            return publisher.PublishAsync(subject == null ? authenticationEvent : authenticationEvent with { SubjectUserId = subject });
        }
    }
}
