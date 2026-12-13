using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;

namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts {
    /// <summary>
    /// Receives authentication events so an application can record them: write them to an audit table, forward them to a
    /// logging or telemetry provider, or put them on a queue. Register one or more with <c>AddAuthenticationEventSink</c>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Delivery is best-effort. Every sink runs concurrently for each event, inside one overall time limit
    /// (<c>AuthenticationEventOptions.SinkTimeout</c>). A sink that throws, or does not finish in time, is logged and counted and
    /// never changes the response to the caller. The library cannot guarantee that an event was recorded. An application that
    /// must not lose a record has to write it in its own transaction (for example an outbox next to the change it audits).
    /// </para>
    /// <para>
    /// A sink must honor <paramref name="cancellationToken"/>, which is cancelled when the time limit passes, and must not block
    /// a thread synchronously. Sinks resolved from the request scope run at the same time, so two sinks must not share a
    /// non-thread-safe scoped object such as one <c>DbContext</c>. The event is immutable and contains no secrets by design; a
    /// sink must not add any, for example by looking up and logging a password or token.
    /// </para>
    /// </remarks>
    public interface IAuthenticationEventSink {
        Task PublishAsync(AuthenticationEvent authenticationEvent, CancellationToken cancellationToken);
    }
}
