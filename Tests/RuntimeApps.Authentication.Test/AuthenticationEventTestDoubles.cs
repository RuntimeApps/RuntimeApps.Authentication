using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using System.Text.Json;

namespace RuntimeApps.Authentication.Test {
    /// <summary>Records what the library publishes, so a flow test can assert on the events and on what they do not contain.</summary>
    public sealed class RecordingEventPublisher: IAuthenticationEventPublisher {
        private readonly List<AuthenticationEvent> _events = [];

        public IReadOnlyList<AuthenticationEvent> Events => _events;

        /// <summary>Runs on every publish, so a test can record when an event happened relative to other steps.</summary>
        public Action OnPublish { get; set; }

        public Task PublishAsync(AuthenticationEvent authenticationEvent) {
            _events.Add(authenticationEvent);
            OnPublish?.Invoke();
            return Task.CompletedTask;
        }

        /// <summary>The one event of the expected type; fails if there is any other event.</summary>
        public T Only<T>() where T : AuthenticationEvent => Assert.IsType<T>(Assert.Single(_events));

        /// <summary>Every recorded event as JSON, for asserting that a known secret value appears nowhere in them.</summary>
        public string Serialized() =>
            string.Concat(_events.Select(item => JsonSerializer.Serialize(item, item.GetType())));
    }
}
