using System.Text.Json;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;

namespace RuntimeApps.Authentication.Sample.Services {
    /// <summary>
    /// Writes every authentication event as one structured log entry, so a logging provider that keeps named properties
    /// (Serilog, Seq, Application Insights, OpenTelemetry logs) can filter by event name, outcome, account or correlation id.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This sink only reads the event and writes to <see cref="ILogger"/>. It never throws on purpose, honors no extra state
    /// and shares no scoped object with other sinks, which is what makes it safe to run next to them (sinks run at the same
    /// time). Do not look up a user here to enrich the entry: an event holds an id, not an email address, by design.
    /// </para>
    /// <para>
    /// A failed outcome is logged as a warning so an alert on warnings catches refused logins, reuse detection and denied
    /// accounts. The event-specific fields (a reason, a provider, a role name) are logged as JSON in <c>Details</c>.
    /// </para>
    /// </remarks>
    public sealed class StructuredLoggingEventSink(ILogger<StructuredLoggingEventSink> logger) : IAuthenticationEventSink {
        public Task PublishAsync(AuthenticationEvent authenticationEvent, CancellationToken cancellationToken) {
            ArgumentNullException.ThrowIfNull(authenticationEvent);
            var level = authenticationEvent.Outcome == AuthenticationEventOutcome.Failure ? LogLevel.Warning : LogLevel.Information;
            if(!logger.IsEnabled(level))
                return Task.CompletedTask;

            // The runtime type is serialized so the event's own fields are included, not only those of the base record.
            var details = JsonSerializer.Serialize(authenticationEvent, authenticationEvent.GetType());
            logger.Log(level,
                "Authentication event {AuthenticationEvent} {Outcome} subject={SubjectUserId} actor={ActorUserId} correlation={CorrelationId} id={EventId} details={Details}",
                authenticationEvent.Name, authenticationEvent.Outcome, authenticationEvent.SubjectUserId,
                authenticationEvent.ActorUserId, authenticationEvent.CorrelationId, authenticationEvent.EventId, details);
            return Task.CompletedTask;
        }
    }
}
