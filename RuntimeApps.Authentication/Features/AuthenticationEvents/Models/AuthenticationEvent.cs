namespace RuntimeApps.Authentication.Features.AuthenticationEvents.Models {
    /// <summary>
    /// The base of every authentication event. An event says what happened and to whom, never how: it carries no password, token,
    /// verification code, authenticator secret, recovery code, verification handle, email address or submitted user name. Derived
    /// events add only typed, bounded fields (an enum, a stable reason constant, an id, a server-known provider or method name).
    /// </summary>
    /// <remarks>
    /// <para>
    /// To publish an event of your own, derive a sealed record, pass a stable lower-case name to the base constructor and publish it
    /// through <c>IAuthenticationEventPublisher</c>. Keep to the same rule: no secrets and no free-form input.
    /// </para>
    /// <para>
    /// The envelope fields (<see cref="EventId"/>, <see cref="OccurredAt"/>, <see cref="CorrelationId"/>,
    /// <see cref="ClientAddress"/>) are set by the publisher; values set by the caller are replaced, except a
    /// <see cref="CorrelationId"/> that is already present.
    /// </para>
    /// </remarks>
    public abstract record AuthenticationEvent {
        protected AuthenticationEvent(string name, AuthenticationEventOutcome outcome = AuthenticationEventOutcome.Success) {
            ArgumentException.ThrowIfNullOrWhiteSpace(name);
            Name = name;
            Outcome = outcome;
        }

        /// <summary>The stable event name, for example <c>login.failed</c>. See <see cref="AuthenticationEventNames"/>.</summary>
        public string Name { get; }

        public AuthenticationEventOutcome Outcome { get; }

        /// <summary>Unique per publish. Lets a sink drop a duplicate if it retries.</summary>
        public Guid EventId { get; init; }

        /// <summary>UTC time of the publish, from the registered <see cref="TimeProvider"/>.</summary>
        public DateTimeOffset OccurredAt { get; init; }

        /// <summary>
        /// Ties the event to the request and to the other events of it: the trace id of the current activity, otherwise the HTTP
        /// trace identifier, otherwise null outside a request.
        /// </summary>
        public string CorrelationId { get; init; }

        /// <summary>The caller's IP address, only when <c>AuthenticationEventOptions.IncludeClientAddress</c> is on.</summary>
        public string ClientAddress { get; init; }

        /// <summary>
        /// The id of the account the event is about, as a string whatever the key type. Null when no account is involved, for
        /// example a login for a user that does not exist.
        /// </summary>
        public string SubjectUserId { get; init; }

        /// <summary>The account that performed the action when it is not the subject, for example an administrator. Otherwise null.</summary>
        public string ActorUserId { get; init; }
    }
}
