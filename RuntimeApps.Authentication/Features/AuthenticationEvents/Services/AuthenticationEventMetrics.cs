using System.Diagnostics.Metrics;

namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Services {
    /// <summary>
    /// The counters the event publisher reports, so a failing audit sink shows up on a dashboard and not only in a log. Listen to
    /// the meter <see cref="MeterName"/> (for example <c>AddMeter("RuntimeApps.Authentication")</c> with OpenTelemetry).
    /// </summary>
    /// <remarks>
    /// Tags are bounded: <c>event</c> is an event name, <c>sink</c> is a sink type name, <c>reason</c> is <c>exception</c> or
    /// <c>timeout</c>. No user data is ever a tag.
    /// </remarks>
    public static class AuthenticationEventMetrics {
        public const string MeterName = "RuntimeApps.Authentication";

        /// <summary>Events handed to at least one sink.</summary>
        public const string PublishedCounterName = "runtimeapps.authentication.events.published";

        /// <summary>Sink invocations that threw or did not finish within the time limit.</summary>
        public const string SinkFailuresCounterName = "runtimeapps.authentication.events.sink_failures";

        public const string EventTag = "event";
        public const string SinkTag = "sink";
        public const string ReasonTag = "reason";
        public const string ExceptionReason = "exception";
        public const string TimeoutReason = "timeout";

        // A meter holds no unmanaged resource, so one for the lifetime of the process is the intended use.
        private static readonly Meter Meter = new(MeterName);

        internal static readonly Counter<long> Published = Meter.CreateCounter<long>(
            PublishedCounterName, description: "Authentication events handed to the registered sinks.");

        internal static readonly Counter<long> SinkFailures = Meter.CreateCounter<long>(
            SinkFailuresCounterName, description: "Authentication event sink invocations that threw or timed out.");
    }
}
