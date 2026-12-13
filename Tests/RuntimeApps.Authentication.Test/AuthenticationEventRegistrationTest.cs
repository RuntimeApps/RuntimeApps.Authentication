using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using RuntimeApps.Authentication.DependencyInjection;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using System.Collections.Concurrent;

namespace RuntimeApps.Authentication.Test {
    public class AuthenticationEventRegistrationTest {
        public sealed class ScopedCounter { }

        public sealed class QueueSink(ConcurrentQueue<AuthenticationEvent> queue): IAuthenticationEventSink {
            public Task PublishAsync(AuthenticationEvent authenticationEvent, CancellationToken cancellationToken) {
                queue.Enqueue(authenticationEvent);
                return Task.CompletedTask;
            }
        }

        public sealed class SecondQueueSink(ConcurrentQueue<AuthenticationEvent> queue): IAuthenticationEventSink {
            public Task PublishAsync(AuthenticationEvent authenticationEvent, CancellationToken cancellationToken) {
                queue.Enqueue(authenticationEvent);
                return Task.CompletedTask;
            }
        }

        /// <summary>A sink that uses a scoped service, as an audit sink using the request's DbContext does.</summary>
        public sealed class ScopedDependencySink(ScopedCounter counter, ConcurrentQueue<ScopedCounter> seen): IAuthenticationEventSink {
            public Task PublishAsync(AuthenticationEvent authenticationEvent, CancellationToken cancellationToken) {
                seen.Enqueue(counter);
                return Task.CompletedTask;
            }
        }

        [Fact]
        public void WithoutRegistration_NoPublisherExists_SoTheLibraryPublishesNothing() {
            var services = Services();
            Builder(services);
            using var provider = services.BuildServiceProvider();

            Assert.Null(provider.GetService<IAuthenticationEventPublisher>());
        }

        [Fact]
        public void AddAuthenticationEvents_RegistersTheSessionContextOncePerScope() {
            var services = Services();
            Builder(services).AddAuthenticationEvents();
            using var provider = services.BuildServiceProvider();
            using var first = provider.CreateScope();
            using var second = provider.CreateScope();

            var inFirst = first.ServiceProvider.GetRequiredService<AuthenticationSessionContext>();

            Assert.Same(inFirst, first.ServiceProvider.GetRequiredService<AuthenticationSessionContext>());
            Assert.NotSame(inFirst, second.ServiceProvider.GetRequiredService<AuthenticationSessionContext>());
            Assert.Null(inFirst.SessionId);
        }

        [Fact]
        public async Task AddAuthenticationEvents_RegistersAPublisherThatDoesNothingWithoutSinks() {
            var services = Services();
            Builder(services).AddAuthenticationEvents();
            await using var provider = services.BuildServiceProvider();
            using var scope = provider.CreateScope();

            var publisher = scope.ServiceProvider.GetRequiredService<IAuthenticationEventPublisher>();
            await publisher.PublishAsync(new PasswordChanged());

            Assert.IsType<AuthenticationEventPublisher>(publisher);
            Assert.Empty(scope.ServiceProvider.GetServices<IAuthenticationEventSink>());
        }

        [Fact]
        public async Task ThePublisherIsScoped() {
            var services = Services();
            Builder(services).AddAuthenticationEvents();
            await using var provider = services.BuildServiceProvider();
            using var first = provider.CreateScope();
            using var second = provider.CreateScope();

            Assert.Same(first.ServiceProvider.GetRequiredService<IAuthenticationEventPublisher>(), first.ServiceProvider.GetRequiredService<IAuthenticationEventPublisher>());
            Assert.NotSame(first.ServiceProvider.GetRequiredService<IAuthenticationEventPublisher>(), second.ServiceProvider.GetRequiredService<IAuthenticationEventPublisher>());
        }

        [Fact]
        public async Task AddAuthenticationEventSink_IsEnoughOnItsOwn_AndDeliversEvents() {
            var queue = new ConcurrentQueue<AuthenticationEvent>();
            var services = Services();
            services.AddSingleton(queue);
            Builder(services).AddAuthenticationEventSink<QueueSink>();
            await using var provider = services.BuildServiceProvider();
            using var scope = provider.CreateScope();

            await scope.ServiceProvider.GetRequiredService<IAuthenticationEventPublisher>().PublishAsync(new LoginSucceeded(AuthenticationMethod.Password));

            Assert.IsType<LoginSucceeded>(Assert.Single(queue));
        }

        [Fact]
        public async Task EveryRegisteredSinkReceivesTheEvent() {
            var queue = new ConcurrentQueue<AuthenticationEvent>();
            var services = Services();
            services.AddSingleton(queue);
            Builder(services).AddAuthenticationEventSink<QueueSink>().AddAuthenticationEventSink<SecondQueueSink>();
            await using var provider = services.BuildServiceProvider();
            using var scope = provider.CreateScope();

            await scope.ServiceProvider.GetRequiredService<IAuthenticationEventPublisher>().PublishAsync(new PasswordReset());

            Assert.Equal(2, queue.Count);
            Assert.Single(queue.Select(item => item.EventId).Distinct());
        }

        [Fact]
        public void TheSameSinkRegisteredTwice_IsRegisteredOnce() {
            var services = Services();
            Builder(services).AddAuthenticationEventSink<QueueSink>().AddAuthenticationEventSink<QueueSink>();

            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IAuthenticationEventSink));
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IAuthenticationEventPublisher));
        }

        [Fact]
        public void ASinkIsScopedByDefault_AndTheLifetimeCanBeChosen() {
            var scoped = Services();
            Builder(scoped).AddAuthenticationEventSink<QueueSink>();
            var singleton = Services();
            Builder(singleton).AddAuthenticationEventSink<QueueSink>(ServiceLifetime.Singleton);

            Assert.Equal(ServiceLifetime.Scoped, Assert.Single(scoped, d => d.ServiceType == typeof(IAuthenticationEventSink)).Lifetime);
            Assert.Equal(ServiceLifetime.Singleton, Assert.Single(singleton, d => d.ServiceType == typeof(IAuthenticationEventSink)).Lifetime);
        }

        [Fact]
        public async Task AScopedSink_SeesTheRequestsOwnScopedServices() {
            var seen = new ConcurrentQueue<ScopedCounter>();
            var services = Services();
            services.AddSingleton(seen);
            services.AddScoped<ScopedCounter>();
            Builder(services).AddAuthenticationEventSink<ScopedDependencySink>();
            await using var provider = services.BuildServiceProvider();
            using var scope = provider.CreateScope();

            await scope.ServiceProvider.GetRequiredService<IAuthenticationEventPublisher>().PublishAsync(new PasswordChanged());

            Assert.Same(scope.ServiceProvider.GetRequiredService<ScopedCounter>(), Assert.Single(seen));
        }

        [Fact]
        public async Task OptionsFromTheDelegate_Apply() {
            var services = Services();
            Builder(services).AddAuthenticationEvents(o => {
                o.IncludeClientAddress = true;
                o.SinkTimeout = TimeSpan.FromSeconds(7);
            });
            await using var provider = services.BuildServiceProvider();

            var options = provider.GetRequiredService<IOptions<AuthenticationEventOptions>>().Value;

            Assert.True(options.IncludeClientAddress);
            Assert.Equal(TimeSpan.FromSeconds(7), options.SinkTimeout);
        }

        [Fact]
        public async Task OptionsAreBoundFromConfiguration() {
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string> {
                ["Authentication:Events:SinkTimeout"] = "00:00:05",
                ["Authentication:Events:IncludeClientAddress"] = "true",
            }).Build();
            var services = Services();
            Builder(services).AddAuthenticationEvents(configuration);
            await using var provider = services.BuildServiceProvider();

            var options = provider.GetRequiredService<IOptions<AuthenticationEventOptions>>().Value;

            Assert.Equal(TimeSpan.FromSeconds(5), options.SinkTimeout);
            Assert.True(options.IncludeClientAddress);
        }

        [Fact]
        public async Task TheDefaults_AreTwoSecondsAndNoClientAddress() {
            var services = Services();
            Builder(services).AddAuthenticationEventSink<QueueSink>();
            await using var provider = services.BuildServiceProvider();

            var options = provider.GetRequiredService<IOptions<AuthenticationEventOptions>>().Value;

            Assert.Equal(TimeSpan.FromSeconds(2), options.SinkTimeout);
            Assert.False(options.IncludeClientAddress);
        }

        [Fact]
        public void InvalidOptions_FailWithTheSettingInTheMessage() {
            var services = Services();
            Builder(services).AddAuthenticationEvents(o => o.SinkTimeout = TimeSpan.Zero);
            using var provider = services.BuildServiceProvider();

            var failure = Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IOptions<AuthenticationEventOptions>>().Value);

            Assert.Contains(nameof(AuthenticationEventOptions.SinkTimeout), failure.Message);
        }

        [Fact]
        public void CallingAddAuthenticationEventsAfterASink_KeepsOnePublisherAndOneValidator() {
            var services = Services();
            Builder(services).AddAuthenticationEventSink<QueueSink>().AddAuthenticationEvents().AddAuthenticationEvents();

            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IAuthenticationEventPublisher));
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IValidateOptions<AuthenticationEventOptions>));
        }

        [Fact]
        public void NullArguments_AreRejected() {
            var builder = Builder(Services());

            Assert.Throws<ArgumentNullException>(() => builder.AddAuthenticationEvents((IConfiguration)null));
            Assert.Throws<ArgumentNullException>(() => AuthenticationEventsBuilderExtensions.AddAuthenticationEvents<IdentityUser, IdentityRole, string>(null));
        }

        private static ServiceCollection Services() {
            var services = new ServiceCollection();
            services.AddSingleton<IUserStore<IdentityUser>>(Mock.Of<IUserStore<IdentityUser>>());
            services.AddSingleton<IRoleStore<IdentityRole>>(Mock.Of<IRoleStore<IdentityRole>>());
            return services;
        }

        private static RuntimeAppsAuthenticationBuilder<IdentityUser, IdentityRole, string> Builder(IServiceCollection services) =>
            services.AddAuthentication().AddRuntimeAppsAuthentication<IdentityUser, IdentityRole, string>();
    }
}
