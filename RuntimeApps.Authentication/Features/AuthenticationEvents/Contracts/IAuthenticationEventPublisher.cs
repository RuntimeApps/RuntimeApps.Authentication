using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;

namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts {
    /// <summary>
    /// Hands an event to every registered <see cref="IAuthenticationEventSink"/>. The library uses it after a security-relevant
    /// change has been saved, and an application can use it to publish its own events, for example an administrative
    /// suspension that the library has no operation for: derive a record from <see cref="AuthenticationEvent"/> and publish it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The publisher stamps the event id, the time and, when it is not already set, the correlation id, then delivers it. It does
    /// nothing when no sink is registered, so auditing is never mandatory.
    /// </para>
    /// <para>
    /// Publishing does not take a cancellation token on purpose: the change being reported is already saved, so an aborted request
    /// must not drop its record. The call is bounded by the sink time limit instead, and it never throws because of a sink.
    /// </para>
    /// </remarks>
    public interface IAuthenticationEventPublisher {
        /// <exception cref="ArgumentNullException"><paramref name="authenticationEvent"/> is null.</exception>
        Task PublishAsync(AuthenticationEvent authenticationEvent);
    }
}
