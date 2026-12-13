using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using RuntimeApps.Authentication.EF.Features.Verification.Configurations;
using RuntimeApps.Authentication.EF.Features.Verification.Stores;
using RuntimeApps.Authentication.Features.Verification.Models;
namespace RuntimeApps.Authentication.Test {
    public class EfVerificationRequestStoreTest {
        [Fact]
        public async Task RequestCanBeCreatedResentAndConsumedOnlyOnce() {
            await using var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync(TestContext.Current.CancellationToken);
            var options = new DbContextOptionsBuilder<TestDbContext>().UseSqlite(connection).Options;
            await using var db = new TestDbContext(options);
            await db.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
            var store = new EfVerificationRequestStore<TestDbContext, int>(db);
            var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
            var request = CreateRequest(10, "handle-hash", now);

            Assert.True(await store.TryCreateAsync(request, now.AddHours(-1), 5, TestContext.Current.CancellationToken));
            Assert.True(request.Id > 0);
            Assert.True(await store.TrySetInitialVerifierAsync(request.Id, "protected-v1", now, now.AddMinutes(10), TestContext.Current.CancellationToken));

            var persisted = await store.FindByHandleHashAsync("handle-hash", TestContext.Current.CancellationToken);
            Assert.NotNull(persisted);
            Assert.Equal(1, persisted.CodeVersion);

            Assert.True(await store.TryIncrementFailedAttemptsAsync(request.Id, 1, 5, now.AddSeconds(10), TestContext.Current.CancellationToken));

            var resentAt = now.AddMinutes(2);
            Assert.True(await store.TryResendAsync(
                request.Id, 1, "protected-v2", resentAt, resentAt.AddMinutes(10),
                TimeSpan.FromSeconds(60), now.AddHours(-1), 5, TestContext.Current.CancellationToken));
            Assert.False(await store.TryConsumeAsync(request.Id, 1, resentAt.AddSeconds(1), TestContext.Current.CancellationToken));
            Assert.True(await store.TryConsumeAsync(request.Id, 2, resentAt.AddSeconds(1), TestContext.Current.CancellationToken));
            Assert.False(await store.TryConsumeAsync(request.Id, 2, resentAt.AddSeconds(2), TestContext.Current.CancellationToken));

            var completed = await db.Set<VerificationRequest<int>>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken);
            Assert.Equal(VerificationRequestStatus.Completed, completed.Status);
            Assert.Equal(2, completed.CodeVersion);
            Assert.Equal(1, completed.FailedAttempts);
        }

        [Fact]
        public async Task TryConsume_ParallelAttemptsWithSameCode_OnlyOneSucceeds() {
            var path = Path.Combine(Path.GetTempPath(), $"verification-{Guid.NewGuid():N}.db");
            var options = new DbContextOptionsBuilder<TestDbContext>().UseSqlite($"Data Source={path};Pooling=False").Options;
            var token = TestContext.Current.CancellationToken;
            var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
            try {
                var request = CreateRequest(10, "handle-hash", now);
                await using(var db = new TestDbContext(options)) {
                    await db.Database.EnsureCreatedAsync(token);
                    var store = new EfVerificationRequestStore<TestDbContext, int>(db);
                    Assert.True(await store.TryCreateAsync(request, now.AddHours(-1), 5, token));
                    Assert.True(await store.TrySetInitialVerifierAsync(request.Id, "protected-v1", now, now.AddMinutes(10), token));
                }

                // Each attempt has its own context and connection, like separate HTTP requests.
                var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(async () => {
                    await using var db = new TestDbContext(options);
                    var store = new EfVerificationRequestStore<TestDbContext, int>(db);
                    return await store.TryConsumeAsync(request.Id, 1, now.AddSeconds(1), token);
                }, token)));

                Assert.Single(results, consumed => consumed);
            }
            finally {
                File.Delete(path);
            }
        }

        [Fact]
        public async Task SendRateLimitIsSharedAcrossRequestsForSameDestination() {
            await using var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync(TestContext.Current.CancellationToken);
            var options = new DbContextOptionsBuilder<TestDbContext>().UseSqlite(connection).Options;
            await using var db = new TestDbContext(options);
            await db.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
            var store = new EfVerificationRequestStore<TestDbContext, int>(db);
            var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

            Assert.True(await store.TryCreateAsync(CreateRequest(10, "first", now), now.AddHours(-1), 1, TestContext.Current.CancellationToken));
            Assert.False(await store.TryCreateAsync(CreateRequest(20, "second", now.AddSeconds(1)), now.AddHours(-1), 1, TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task SupersedeOtherPending_EndsTheUsersOtherPendingRequestsOfThePurposeOnly() {
            await using var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync(TestContext.Current.CancellationToken);
            var options = new DbContextOptionsBuilder<TestDbContext>().UseSqlite(connection).Options;
            await using var db = new TestDbContext(options);
            await db.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
            var store = new EfVerificationRequestStore<TestDbContext, int>(db);
            var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

            var kept = CreateRequest(10, "kept", now, VerificationPurpose.EmailChange, "kept@example.com");
            var other = CreateRequest(10, "other", now, VerificationPurpose.EmailChange, "other@example.com");
            var otherPurpose = CreateRequest(10, "purpose", now, VerificationPurpose.Registration, "kept@example.com");
            var otherUser = CreateRequest(20, "user", now, VerificationPurpose.EmailChange, "user@example.com");
            foreach(var request in new[] { kept, other, otherPurpose, otherUser })
                Assert.True(await store.TryCreateAsync(request, now.AddHours(-1), 5, TestContext.Current.CancellationToken));

            await store.SupersedeOtherPendingAsync(10, VerificationPurpose.EmailChange, VerificationChannel.Email, kept.Id, TestContext.Current.CancellationToken);

            async Task<VerificationRequestStatus> StatusOf(string handleHash) => (await store.FindByHandleHashAsync(handleHash, TestContext.Current.CancellationToken)).Status;
            Assert.Equal(VerificationRequestStatus.Pending, await StatusOf("kept"));
            Assert.Equal(VerificationRequestStatus.Superseded, await StatusOf("other"));
            Assert.Equal(VerificationRequestStatus.Pending, await StatusOf("purpose"));
            Assert.Equal(VerificationRequestStatus.Pending, await StatusOf("user"));
        }

        private static VerificationRequest<int> CreateRequest(int userId,
                                                              string handleHash,
                                                              DateTimeOffset now,
                                                              VerificationPurpose purpose = VerificationPurpose.Registration,
                                                              string destination = "person@example.com") => new() {
                UserId = userId,
                Purpose = purpose,
                Channel = VerificationChannel.Email,
                Destination = destination,
                NormalizedDestination = destination.ToUpperInvariant(),
                PublicHandleHash = handleHash,
                CodeVerifier = string.Empty,
                CodeVersion = 0,
                FailedAttempts = 0,
                SendCount = 1,
                CreatedAt = now,
                LastSentAt = now,
                ExpiresAt = now.AddMinutes(10),
                Status = VerificationRequestStatus.Pending
            };

        private sealed class TestDbContext: IdentityDbContext<IdentityUser<int>, IdentityRole<int>, int> {
            public TestDbContext(DbContextOptions<TestDbContext> options) : base(options) { }

            protected override void OnModelCreating(ModelBuilder modelBuilder) {
                base.OnModelCreating(modelBuilder);
                modelBuilder.AddVerificationRequestEntity<int>();
            }
        }
    }
}
