using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;

namespace RuntimeApps.Authentication.Test {
    /// <summary>
    /// The failure rules of event delivery: a sink never changes the caller's outcome, a slow or stuck sink is abandoned at the time
    /// limit, and every failure is logged without the event's fields and counted. Timing-dependent tests use a short limit and a
    /// generous wait, so they assert behavior and not speed.
    /// </summary>
    public class AuthenticationEventPublisherTest {
        private static readonly TimeSpan Generous = TimeSpan.FromSeconds(15);

        // An application's own event, published through the same publisher as the library's.
        public sealed record TestEvent(string EventName, string Payload = null): AuthenticationEvent(EventName);

        public sealed class RecordingSink: IAuthenticationEventSink {
            public ConcurrentQueue<AuthenticationEvent> Events { get; } = new();
            public ConcurrentQueue<CancellationToken> Tokens { get; } = new();

            public Task PublishAsync(AuthenticationEvent authenticationEvent, CancellationToken cancellationToken) {
                Events.Enqueue(authenticationEvent);
                Tokens.Enqueue(cancellationToken);
                return Task.CompletedTask;
            }
        }

        public sealed class AsyncThrowingSink: IAuthenticationEventSink {
            public async Task PublishAsync(AuthenticationEvent authenticationEvent, CancellationToken cancellationToken) {
                await Task.Yield();
                throw new InvalidOperationException("the sink failed");
            }
        }

        public sealed class SyncThrowingSink: IAuthenticationEventSink {
            public Task PublishAsync(AuthenticationEvent authenticationEvent, CancellationToken cancellationToken) =>
                throw new InvalidOperationException("the sink failed");
        }

        public sealed class NullTaskSink: IAuthenticationEventSink {
            public Task PublishAsync(AuthenticationEvent authenticationEvent, CancellationToken cancellationToken) => null;
        }

        /// <summary>Waits until it is cancelled, as a well-behaved slow sink does.</summary>
        public sealed class HangingSink: IAuthenticationEventSink {
            public TaskCompletionSource<bool> SawCancellation { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

            public async Task PublishAsync(AuthenticationEvent authenticationEvent, CancellationToken cancellationToken) {
                try {
                    await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                }
                catch(OperationCanceledException) {
                    SawCancellation.TrySetResult(true);
                    throw;
                }
            }
        }

        /// <summary>Ignores its cancellation token and finishes only when the test says so.</summary>
        public sealed class UncooperativeSink: IAuthenticationEventSink {
            public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

            public Task PublishAsync(AuthenticationEvent authenticationEvent, CancellationToken cancellationToken) => Release.Task;
        }

        /// <summary>Registers a cancellation callback that throws, then waits for cancellation.</summary>
        public sealed class ThrowingCallbackSink: IAuthenticationEventSink {
            public Task PublishAsync(AuthenticationEvent authenticationEvent, CancellationToken cancellationToken) {
                cancellationToken.Register(() => throw new InvalidOperationException("a callback failed"));
                return Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }
        }

        private sealed class FixedTimeProvider(DateTimeOffset now): TimeProvider {
            public override DateTimeOffset GetUtcNow() => now;
        }

        private sealed class ListLogger: ILogger<AuthenticationEventPublisher> {
            public ConcurrentQueue<(LogLevel Level, string Message, Exception Exception)> Entries { get; } = new();

            public IDisposable BeginScope<TState>(TState state) => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel,
                                    EventId eventId,
                                    TState state,
                                    Exception exception,
                                    Func<TState, Exception, string> formatter) =>
                Entries.Enqueue((logLevel, formatter(state, exception), exception));
        }

        /// <summary>Listens to the library's meter. Filter by event name: the meter is shared by every test in the process.</summary>
        private sealed class MetricCapture: IDisposable {
            private readonly MeterListener _listener = new();
            private readonly ConcurrentQueue<(string Instrument, long Value, Dictionary<string, object> Tags)> _measurements = new();

            public MetricCapture() {
                _listener.InstrumentPublished = (instrument, listener) => {
                    if(instrument.Meter.Name == AuthenticationEventMetrics.MeterName)
                        listener.EnableMeasurementEvents(instrument);
                };
                _listener.SetMeasurementEventCallback<long>((instrument, measurement, tags, state) =>
                    _measurements.Enqueue((instrument.Name, measurement, tags.ToArray().ToDictionary(tag => tag.Key, tag => tag.Value))));
                _listener.Start();
            }

            public long Published(string eventName) => Sum(AuthenticationEventMetrics.PublishedCounterName, eventName, null);

            public long Failures(string eventName, string reason) => Sum(AuthenticationEventMetrics.SinkFailuresCounterName, eventName, reason);

            public IReadOnlyList<Dictionary<string, object>> FailureTags(string eventName) => _measurements
                .Where(item => item.Instrument == AuthenticationEventMetrics.SinkFailuresCounterName && (string)item.Tags[AuthenticationEventMetrics.EventTag] == eventName)
                .Select(item => item.Tags)
                .ToList();

            private long Sum(string instrument, string eventName, string reason) => _measurements
                .Where(item => item.Instrument == instrument &&
                               item.Tags.TryGetValue(AuthenticationEventMetrics.EventTag, out var tag) && (string)tag == eventName &&
                               (reason == null || (item.Tags.TryGetValue(AuthenticationEventMetrics.ReasonTag, out var why) && (string)why == reason)))
                .Sum(item => item.Value);

            public void Dispose() => _listener.Dispose();
        }

        private static string UniqueName() => "test." + Guid.NewGuid().ToString("N");

        private static AuthenticationEventPublisher Publisher(IEnumerable<IAuthenticationEventSink> sinks,
                                                              Action<AuthenticationEventOptions> configure = null,
                                                              IHttpContextAccessor accessor = null,
                                                              TimeProvider time = null,
                                                              ILogger<AuthenticationEventPublisher> logger = null) {
            // A long default limit, so a slow machine can never turn a "sink threw" test into a timeout. Timeout tests shorten it.
            var options = new AuthenticationEventOptions { SinkTimeout = TimeSpan.FromSeconds(30) };
            configure?.Invoke(options);
            return new AuthenticationEventPublisher(sinks, Options.Create(options), time, accessor, logger);
        }

        private static IHttpContextAccessor AccessorFor(HttpContext context) => Mock.Of<IHttpContextAccessor>(accessor => accessor.HttpContext == context);

        private static DefaultHttpContext RequestFrom(string address, string traceIdentifier) {
            var context = new DefaultHttpContext { TraceIdentifier = traceIdentifier };
            context.Connection.RemoteIpAddress = IPAddress.Parse(address);
            return context;
        }

        [Fact]
        public async Task WithoutSinks_PublishingDoesNothing() {
            using var metrics = new MetricCapture();
            var name = UniqueName();

            await Publisher([]).PublishAsync(new TestEvent(name));

            Assert.Equal(0, metrics.Published(name));
        }

        [Fact]
        public async Task APublishStampsTheEnvelope_AndKeepsTheEventsOwnFields() {
            var sink = new RecordingSink();
            var now = new DateTimeOffset(2026, 12, 7, 8, 0, 0, TimeSpan.Zero);

            await Publisher([sink], time: new FixedTimeProvider(now))
                .PublishAsync(new LoginFailed(AuthenticationMethod.Password, LoginFailureReasons.LockedOut, StatusReason: "locked_out") { SubjectUserId = "42" });

            var received = Assert.IsType<LoginFailed>(Assert.Single(sink.Events));
            Assert.NotEqual(Guid.Empty, received.EventId);
            Assert.Equal(now, received.OccurredAt);
            Assert.Equal("42", received.SubjectUserId);
            Assert.Equal(LoginFailureReasons.LockedOut, received.Reason);
            Assert.Equal(AuthenticationMethod.Password, received.Method);
            Assert.Equal(AuthenticationEventOutcome.Failure, received.Outcome);
            Assert.Equal(AuthenticationEventNames.LoginFailed, received.Name);
        }

        [Fact]
        public async Task EachPublishGetsItsOwnEventId_AndTheCallersEventIsNotChanged() {
            var sink = new RecordingSink();
            var publisher = Publisher([sink]);
            var original = new PasswordChanged();

            await publisher.PublishAsync(original);
            await publisher.PublishAsync(original);

            Assert.Equal(2, sink.Events.Select(item => item.EventId).Distinct().Count());
            Assert.Equal(Guid.Empty, original.EventId);
            Assert.Null(original.CorrelationId);
        }

        [Fact]
        public async Task EverySinkReceivesTheSameEvent() {
            var sinks = new[] { new RecordingSink(), new RecordingSink(), new RecordingSink() };

            await Publisher(sinks).PublishAsync(new PasswordReset());

            Assert.Single(sinks.Select(sink => Assert.Single(sink.Events).EventId).Distinct());
        }

        [Fact]
        public async Task AppSpecificEvents_FlowThroughWithTheirOwnName() {
            var sink = new RecordingSink();
            var name = UniqueName();

            await Publisher([sink]).PublishAsync(new TestEvent(name, "suspended") {
                SubjectUserId = "7",
                ActorUserId = "1"
            });

            var received = Assert.IsType<TestEvent>(Assert.Single(sink.Events));
            Assert.Equal(name, received.Name);
            Assert.Equal("1", received.ActorUserId);
            Assert.NotEqual(Guid.Empty, received.EventId);
        }

        [Fact]
        public async Task PublishingNull_IsAProgrammingError() {
            await Assert.ThrowsAsync<ArgumentNullException>(() => Publisher([new RecordingSink()]).PublishAsync(null));
        }

        [Fact]
        public async Task TheCorrelationId_IsTheActivityTraceId_WhenAnActivityIsRunning() {
            var sink = new RecordingSink();
            using var activity = new Activity("authentication-event-test").Start();

            await Publisher([sink], accessor: AccessorFor(RequestFrom("10.1.2.3", "http-trace"))).PublishAsync(new PasswordChanged());

            Assert.Equal(activity.TraceId.ToString(), Assert.Single(sink.Events).CorrelationId);
        }

        [Fact]
        public async Task TheCorrelationId_FallsBackToTheHttpTraceIdentifier() {
            Activity.Current = null;
            var sink = new RecordingSink();

            await Publisher([sink], accessor: AccessorFor(RequestFrom("10.1.2.3", "http-trace"))).PublishAsync(new PasswordChanged());

            Assert.Equal("http-trace", Assert.Single(sink.Events).CorrelationId);
        }

        [Fact]
        public async Task TheCorrelationId_IsNullOutsideARequest() {
            Activity.Current = null;
            var sink = new RecordingSink();

            await Publisher([sink]).PublishAsync(new PasswordChanged());

            Assert.Null(Assert.Single(sink.Events).CorrelationId);
        }

        [Fact]
        public async Task ACorrelationIdTheCallerSet_IsKept() {
            var sink = new RecordingSink();

            await Publisher([sink], accessor: AccessorFor(RequestFrom("10.1.2.3", "http-trace")))
                .PublishAsync(new PasswordChanged { CorrelationId = "from-the-caller" });

            Assert.Equal("from-the-caller", Assert.Single(sink.Events).CorrelationId);
        }

        [Fact]
        public async Task TheClientAddress_IsLeftOutByDefault_EvenWhenTheCallerSetOne() {
            var sink = new RecordingSink();

            await Publisher([sink], accessor: AccessorFor(RequestFrom("10.1.2.3", "t")))
                .PublishAsync(new PasswordChanged { ClientAddress = "6.6.6.6" });

            Assert.Null(Assert.Single(sink.Events).ClientAddress);
        }

        [Fact]
        public async Task TheClientAddress_IsIncludedWhenTheOptionIsOn() {
            var sink = new RecordingSink();

            await Publisher([sink], o => o.IncludeClientAddress = true, AccessorFor(RequestFrom("10.1.2.3", "t")))
                .PublishAsync(new PasswordChanged());

            Assert.Equal("10.1.2.3", Assert.Single(sink.Events).ClientAddress);
        }

        [Fact]
        public async Task TheClientAddress_IsNullWhenThereIsNoRequest() {
            var sink = new RecordingSink();

            await Publisher([sink], o => o.IncludeClientAddress = true).PublishAsync(new PasswordChanged());

            Assert.Null(Assert.Single(sink.Events).ClientAddress);
        }

        [Fact]
        public async Task APublishIsCountedOnce_NotOncePerSink() {
            using var metrics = new MetricCapture();
            var name = UniqueName();

            await Publisher([new RecordingSink(), new RecordingSink()]).PublishAsync(new TestEvent(name));

            Assert.Equal(1, metrics.Published(name));
        }

        [Fact]
        public async Task OnSuccess_TheSinkGetsATokenThatIsNotCancelled() {
            var sink = new RecordingSink();

            await Publisher([sink]).PublishAsync(new PasswordChanged());

            Assert.False(Assert.Single(sink.Tokens).IsCancellationRequested);
        }

        [Theory]
        [InlineData("async")]
        [InlineData("sync")]
        [InlineData("null-task")]
        public async Task ASinkThatFails_DoesNotReachTheCaller_StopOthers_OrLeakTheEvent(string kind) {
            IAuthenticationEventSink failing = kind switch {
                "async" => new AsyncThrowingSink(),
                "sync" => new SyncThrowingSink(),
                _ => new NullTaskSink()
            };
            var healthy = new RecordingSink();
            var logger = new ListLogger();
            using var metrics = new MetricCapture();
            var name = UniqueName();

            // The failing sink is listed first: the healthy one must still get the event.
            await Publisher([failing, healthy], logger: logger).PublishAsync(new TestEvent(name, "PAYLOAD-MARKER"));

            Assert.Single(healthy.Events);
            Assert.Equal(1, metrics.Failures(name, AuthenticationEventMetrics.ExceptionReason));
            var tags = Assert.Single(metrics.FailureTags(name));
            Assert.Equal(failing.GetType().Name, tags[AuthenticationEventMetrics.SinkTag]);

            var entry = Assert.Single(logger.Entries);
            Assert.Equal(LogLevel.Warning, entry.Level);
            Assert.Contains(failing.GetType().FullName, entry.Message);
            Assert.Contains(name, entry.Message);
            Assert.DoesNotContain("PAYLOAD-MARKER", entry.Message);
        }

        [Fact]
        public async Task ASlowSink_IsAbandonedAtTheTimeLimit_AndToldToStop() {
            var hanging = new HangingSink();
            var healthy = new RecordingSink();
            var logger = new ListLogger();
            using var metrics = new MetricCapture();
            var name = UniqueName();

            await Publisher([hanging, healthy], o => o.SinkTimeout = TimeSpan.FromMilliseconds(200), logger: logger)
                .PublishAsync(new TestEvent(name))
                .WaitAsync(Generous, TestContext.Current.CancellationToken);

            Assert.Single(healthy.Events);
            await hanging.SawCancellation.Task.WaitAsync(Generous, TestContext.Current.CancellationToken);
            Assert.Equal(1, metrics.Failures(name, AuthenticationEventMetrics.TimeoutReason));
            Assert.Equal(0, metrics.Failures(name, AuthenticationEventMetrics.ExceptionReason));
            var entry = Assert.Single(logger.Entries);
            Assert.Equal(LogLevel.Warning, entry.Level);
            Assert.Contains("did not finish", entry.Message);
            Assert.Contains(name, entry.Message);
        }

        [Fact]
        public async Task ASinkThatIgnoresCancellation_CannotHangThePublisher_AndIsNotReportedTwice() {
            var uncooperative = new UncooperativeSink();
            using var metrics = new MetricCapture();
            var name = UniqueName();

            await Publisher([uncooperative], o => o.SinkTimeout = TimeSpan.FromMilliseconds(200))
                .PublishAsync(new TestEvent(name))
                .WaitAsync(Generous, TestContext.Current.CancellationToken);
            Assert.Equal(1, metrics.Failures(name, AuthenticationEventMetrics.TimeoutReason));

            // It fails after it was given up on. That is not reported again, and nothing is unobserved.
            uncooperative.Release.SetException(new InvalidOperationException("too late"));
            await Task.Delay(300, TestContext.Current.CancellationToken);

            Assert.Equal(0, metrics.Failures(name, AuthenticationEventMetrics.ExceptionReason));
            Assert.Equal(1, metrics.Failures(name, AuthenticationEventMetrics.TimeoutReason));
        }

        [Fact]
        public async Task SinksRunAtTheSameTime_AFastSinkDoesNotWaitForASlowOne() {
            var slow = new UncooperativeSink();
            var fast = new RecordingSink();
            using var metrics = new MetricCapture();
            var name = UniqueName();

            // The slow sink is first and has not finished, yet the fast one already has the event.
            var publishing = Publisher([slow, fast]).PublishAsync(new TestEvent(name));
            Assert.Single(fast.Events);
            Assert.False(publishing.IsCompleted);

            slow.Release.SetResult();
            await publishing.WaitAsync(Generous, TestContext.Current.CancellationToken);
            Assert.Equal(0, metrics.Failures(name, AuthenticationEventMetrics.TimeoutReason));
        }

        [Fact]
        public async Task ACancellationCallbackThatThrows_DoesNotReachTheCaller() {
            var logger = new ListLogger();
            using var metrics = new MetricCapture();
            var name = UniqueName();

            await Publisher([new ThrowingCallbackSink()], o => o.SinkTimeout = TimeSpan.FromMilliseconds(200), logger: logger)
                .PublishAsync(new TestEvent(name))
                .WaitAsync(Generous, TestContext.Current.CancellationToken);

            Assert.Equal(1, metrics.Failures(name, AuthenticationEventMetrics.TimeoutReason));
        }

        [Fact]
        public void TheConstructor_RejectsMissingDependencies() {
            Assert.Throws<ArgumentNullException>(() => new AuthenticationEventPublisher(null, Options.Create(new AuthenticationEventOptions())));
            Assert.Throws<ArgumentNullException>(() => new AuthenticationEventPublisher([], null));
        }
    }
}
