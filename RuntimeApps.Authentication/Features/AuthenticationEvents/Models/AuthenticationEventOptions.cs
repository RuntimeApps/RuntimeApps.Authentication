namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>Options for event delivery. Bound from <see cref="SectionName"/>.</summary>
    public sealed class AuthenticationEventOptions {
        public const string SectionName = "Authentication:Events";

        /// <summary>The longest <see cref="SinkTimeout"/> that is accepted.</summary>
        public static readonly TimeSpan MaximumSinkTimeout = TimeSpan.FromMinutes(1);

        /// <summary>
        /// How long the library waits for the sinks of one event before it stops waiting, logs the sinks that have not finished
        /// and carries on. The default is two seconds. Sinks are asked to stop through their cancellation token.
        /// </summary>
        public TimeSpan SinkTimeout { get; set; } = TimeSpan.FromSeconds(2);

        /// <summary>
        /// Adds the client IP address to every event. Off by default: an address is personal data, and the library stores none.
        /// Failed-login investigations are much easier with it, so turn it on when you have a retention rule for audit data.
        /// </summary>
        public bool IncludeClientAddress { get; set; }

        public void Validate() {
            if(SinkTimeout <= TimeSpan.Zero)
                throw new InvalidOperationException($"{nameof(SinkTimeout)} must be greater than zero.");
            if(SinkTimeout > MaximumSinkTimeout)
                throw new InvalidOperationException($"{nameof(SinkTimeout)} must not exceed {MaximumSinkTimeout}.");
        }
    }
}
