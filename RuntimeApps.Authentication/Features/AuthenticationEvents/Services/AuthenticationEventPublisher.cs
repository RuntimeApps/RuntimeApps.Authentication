using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using System.Diagnostics;

namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Services {
    /// <summary>
    /// Default <see cref="IAuthenticationEventPublisher"/>. Delivery is best-effort: every sink runs concurrently and the whole
    /// delivery is bounded by <see cref="AuthenticationEventOptions.SinkTimeout"/>.
    /// </summary>
    /// <remarks>
    /// A sink that throws, throws synchronously, returns no task, or does not finish in time is logged (event name, event id and
    /// sink type; never the event's fields) and counted, and the other sinks and the caller are unaffected. After the time limit
    /// the sinks are asked to stop through their cancellation token; a sink that ignores it keeps running in the background and
    /// is no longer waited for. Nothing a sink does later is reported again.
    /// </remarks>
    public sealed class AuthenticationEventPublisher: IAuthenticationEventPublisher {
        private readonly IAuthenticationEventSink[] _sinks;
        private readonly AuthenticationEventOptions _options;
        private readonly TimeProvider _timeProvider;
        private readonly IHttpContextAccessor _httpContextAccessor;
        private readonly ILogger _logger;

        public AuthenticationEventPublisher(IEnumerable<IAuthenticationEventSink> sinks,
                                            IOptions<AuthenticationEventOptions> options,
                                            TimeProvider timeProvider = null,
                                            IHttpContextAccessor httpContextAccessor = null,
                                            ILogger<AuthenticationEventPublisher> logger = null) {
            ArgumentNullException.ThrowIfNull(sinks);
            ArgumentNullException.ThrowIfNull(options);
            _sinks = sinks.ToArray();
            _options = options.Value ?? throw new ArgumentNullException(nameof(options));
            _timeProvider = timeProvider ?? TimeProvider.System;
            _httpContextAccessor = httpContextAccessor;
            _logger = logger ?? NullLogger<AuthenticationEventPublisher>.Instance;
        }

        public async Task PublishAsync(AuthenticationEvent authenticationEvent) {
            ArgumentNullException.ThrowIfNull(authenticationEvent);
            // Auditing is optional: with no sink there is nothing to stamp, count or wait for.
            if(_sinks.Length == 0)
                return;

            var stamped = Stamp(authenticationEvent);
            AuthenticationEventMetrics.Published.Add(1, new TagList { { AuthenticationEventMetrics.EventTag, stamped.Name } });

            // Not disposed on purpose: a sink that ignores the timeout may still hold the token, and a source without a timer
            // owns nothing that needs releasing.
            var sinkCancellation = new CancellationTokenSource();
            var invocations = new Task[_sinks.Length];
            for(var index = 0; index < _sinks.Length; index++)
                invocations[index] = InvokeSinkAsync(_sinks[index], stamped, sinkCancellation.Token);

            var all = Task.WhenAll(invocations);
            if(all.IsCompleted)
                return;

            using var delayCancellation = new CancellationTokenSource();
            var delay = Task.Delay(_options.SinkTimeout, _timeProvider, delayCancellation.Token);
            if(await Task.WhenAny(all, delay).ConfigureAwait(false) == all) {
                delayCancellation.Cancel();
                return;
            }

            // Decided before the sinks are told to stop: a cooperative sink finishes the moment it is cancelled, and it still
            // missed the time limit.
            var timedOut = new bool[invocations.Length];
            for(var index = 0; index < invocations.Length; index++)
                timedOut[index] = !invocations[index].IsCompleted;

            // Cancellation callbacks are the sinks' code, so an exception from one of them must not reach the caller.
            try {
                sinkCancellation.Cancel();
            }
            catch(Exception exception) {
                _logger.LogDebug(exception, "A sink's cancellation callback threw while {EventName} ({EventId}) timed out.", stamped.Name, stamped.EventId);
            }

            for(var index = 0; index < timedOut.Length; index++) {
                if(timedOut[index])
                    ReportTimeout(_sinks[index], stamped);
            }
        }

        /// <summary>Never faults: every outcome of the sink is handled here.</summary>
        private async Task InvokeSinkAsync(IAuthenticationEventSink sink, AuthenticationEvent authenticationEvent, CancellationToken cancellationToken) {
            try {
                await sink.PublishAsync(authenticationEvent, cancellationToken).ConfigureAwait(false);
            }
            catch(Exception exception) when(!cancellationToken.IsCancellationRequested) {
                ReportFailure(sink, authenticationEvent, exception);
            }
            catch(Exception) {
                // The time limit has passed: the publisher already reported this sink as timed out, once.
            }
        }

        private AuthenticationEvent Stamp(AuthenticationEvent authenticationEvent) {
            var context = _httpContextAccessor?.HttpContext;
            return authenticationEvent with {
                EventId = Guid.NewGuid(),
                OccurredAt = _timeProvider.GetUtcNow(),
                CorrelationId = string.IsNullOrWhiteSpace(authenticationEvent.CorrelationId) ? ResolveCorrelationId(context) : authenticationEvent.CorrelationId,
                // Replaced even when the caller set one, so the option alone decides whether an address leaves the library.
                ActorUserId = string.IsNullOrWhiteSpace(authenticationEvent.ActorUserId)
                    ? ResolveActor(context, authenticationEvent.SubjectUserId) : authenticationEvent.ActorUserId,
                ClientAddress = _options.IncludeClientAddress ? context?.Connection.RemoteIpAddress?.ToString() : null
            };
        }

        /// <summary>
        /// The signed-in caller's id when it differs from the subject, which is how an administrator's action on another account is
        /// attributed. A user acting on their own account has no actor, and an anonymous request has none either.
        /// </summary>
        private static string ResolveActor(HttpContext context, string subjectUserId) {
            var caller = context?.User?.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value;
            return string.IsNullOrWhiteSpace(caller) || string.Equals(caller, subjectUserId, StringComparison.Ordinal) ? null : caller;
        }

        private static string ResolveCorrelationId(HttpContext context) {
            var activity = Activity.Current;
            if(activity != null)
                return activity.IdFormat == ActivityIdFormat.W3C ? activity.TraceId.ToString() : activity.RootId;
            return context?.TraceIdentifier;
        }

        private void ReportFailure(IAuthenticationEventSink sink, AuthenticationEvent authenticationEvent, Exception exception) {
            AuthenticationEventMetrics.SinkFailures.Add(1, FailureTags(sink, authenticationEvent, AuthenticationEventMetrics.ExceptionReason));
            // The exception is the sink's own. The event's fields are deliberately not part of the message.
            _logger.LogWarning(exception, "Authentication event sink {Sink} failed to handle {EventName} ({EventId}).",
                sink.GetType().FullName, authenticationEvent.Name, authenticationEvent.EventId);
        }

        private void ReportTimeout(IAuthenticationEventSink sink, AuthenticationEvent authenticationEvent) {
            AuthenticationEventMetrics.SinkFailures.Add(1, FailureTags(sink, authenticationEvent, AuthenticationEventMetrics.TimeoutReason));
            _logger.LogWarning("Authentication event sink {Sink} did not finish handling {EventName} ({EventId}) within {Timeout}.",
                sink.GetType().FullName, authenticationEvent.Name, authenticationEvent.EventId, _options.SinkTimeout);
        }

        private static TagList FailureTags(IAuthenticationEventSink sink, AuthenticationEvent authenticationEvent, string reason) => new() {
            { AuthenticationEventMetrics.EventTag, authenticationEvent.Name },
            { AuthenticationEventMetrics.SinkTag, sink.GetType().Name },
            { AuthenticationEventMetrics.ReasonTag, reason }
        };
    }
}
