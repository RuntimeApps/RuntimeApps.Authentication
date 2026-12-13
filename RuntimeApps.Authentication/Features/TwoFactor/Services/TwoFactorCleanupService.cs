using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Models;

namespace RuntimeApps.Authentication.Features.TwoFactor.Services {
    public sealed class TwoFactorCleanupService<TKey>(
        ITwoFactorChallengeStore<TKey> store,
        IOptions<TwoFactorOptions> options,
        TimeProvider timeProvider): ITwoFactorCleanupService<TKey> where TKey : IEquatable<TKey> {
        public async Task<int> CleanupAsync(CancellationToken cancellationToken = default) {
            var value = options.Value;
            return await store.DeleteExpiredAsync(timeProvider.GetUtcNow(), value.CleanupRetention, value.CleanupBatchSize, cancellationToken);
        }
    }
}
