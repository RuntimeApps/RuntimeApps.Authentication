using RuntimeApps.Authentication.Features.TwoFactor.Models;

namespace RuntimeApps.Authentication.Features.TwoFactor.Contracts {
    /// <summary>
    /// Persistence contract for login challenges and the used-code ledger. State-changing methods must be atomic;
    /// implementations must use conditional updates, transactions or unique constraints so that parallel
    /// requests cannot exceed attempt limits, consume a challenge twice or accept the same code twice.
    /// </summary>
    public interface ITwoFactorChallengeStore<TKey> where TKey : IEquatable<TKey> {
        /// <summary>
        /// Stores a new pending challenge. In the same transaction, the user's oldest unexpired pending challenges
        /// are superseded so at most <paramref name="maxPendingPerUser"/> remain, including the new one.
        /// </summary>
        Task CreateAsync(TwoFactorChallenge<TKey> challenge, int maxPendingPerUser, CancellationToken cancellationToken = default);

        Task<TwoFactorChallenge<TKey>> FindByHandleHashAsync(string handleHash, CancellationToken cancellationToken = default);

        /// <summary>
        /// Counts one attempt before the code is checked. Succeeds only while the challenge is pending, unexpired and
        /// below <paramref name="maxAttempts"/>. The attempt is spent whether or not the code turns out to be correct.
        /// </summary>
        Task<bool> TryReserveAttemptAsync(TKey challengeId,
                                          int maxAttempts,
                                          DateTimeOffset now,
                                          CancellationToken cancellationToken = default);

        /// <summary>
        /// Counts one code delivery before it is sent. Succeeds only while the challenge is pending and unexpired, has
        /// fewer than <paramref name="maxSends"/> deliveries, the challenge's last delivery is at least
        /// <paramref name="cooldown"/> ago, and no other challenge of the same user was delivered to within
        /// <paramref name="userCooldown"/>. The check and the update are one atomic step, so parallel requests cannot
        /// exceed the limits. The delivery is spent whether or not sending later succeeds.
        /// </summary>
        Task<bool> TryReserveSendAsync(TKey challengeId,
                                       int maxSends,
                                       TimeSpan cooldown,
                                       TimeSpan userCooldown,
                                       DateTimeOffset now,
                                       CancellationToken cancellationToken = default);

        /// <summary>Marks a pending, unexpired challenge as completed. Returns false if it was already consumed, superseded or expired.</summary>
        Task<bool> TryConsumeAsync(TKey challengeId, DateTimeOffset now, CancellationToken cancellationToken = default);

        /// <summary>
        /// Records an accepted code. Returns false when the same user, method and code hash is already recorded
        /// and not yet expired, which means the code is being replayed.
        /// </summary>
        Task<bool> TryMarkCodeUsedAsync(TKey userId,
                                        string method,
                                        string codeHash,
                                        DateTimeOffset usedAt,
                                        DateTimeOffset expiresAt,
                                        CancellationToken cancellationToken = default);

        /// <summary>
        /// Permanently removes challenges and ledger entries that can no longer matter. Deletes at most
        /// <paramref name="batchSize"/> rows in total and returns how many were deleted. Ledger entries are deleted once
        /// expired. Challenges are deleted once they expired more than <paramref name="retention"/> before
        /// <paramref name="now"/>. Never deletes a row that is still usable, and must reject a negative
        /// <paramref name="retention"/>.
        /// </summary>
        Task<int> DeleteExpiredAsync(DateTimeOffset now,
                                     TimeSpan retention,
                                     int batchSize,
                                     CancellationToken cancellationToken = default);
    }
}
