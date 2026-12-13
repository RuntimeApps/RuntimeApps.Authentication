using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Models;

namespace RuntimeApps.Authentication.Sample.EmailVerification {
    /// <summary>
    /// Example scheduler for two-factor cleanup. The library never runs cleanup by itself: the application decides
    /// when and how often. Cleanup removes expired login challenges and used-code records that are past their
    /// retention. Each call deletes at most <c>CleanupBatchSize</c> records, so the worker repeats the call until a
    /// batch comes back smaller than that. Running this on several instances at once is safe.
    /// </summary>
    public sealed class TwoFactorCleanupWorker(
        IServiceScopeFactory scopeFactory,
        ILogger<TwoFactorCleanupWorker> logger): BackgroundService {
        private static readonly TimeSpan StartupDelay = TimeSpan.FromMinutes(1);
        private static readonly TimeSpan Interval = TimeSpan.FromMinutes(30);

        protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
            try {
                await Task.Delay(StartupDelay, stoppingToken);
                using var timer = new PeriodicTimer(Interval);
                do {
                    await RunOnceAsync(stoppingToken);
                } while(await timer.WaitForNextTickAsync(stoppingToken));
            }
            catch(OperationCanceledException) when(stoppingToken.IsCancellationRequested) {
                // Normal shutdown.
            }
        }

        private async Task RunOnceAsync(CancellationToken cancellationToken) {
            try {
                await using var scope = scopeFactory.CreateAsyncScope();
                var cleanup = scope.ServiceProvider.GetRequiredService<ITwoFactorCleanupService<int>>();
                var batchSize = scope.ServiceProvider.GetRequiredService<IOptions<TwoFactorOptions>>().Value.CleanupBatchSize;

                var total = 0;
                int deleted;
                do {
                    deleted = await cleanup.CleanupAsync(cancellationToken);
                    total += deleted;
                } while(deleted >= batchSize);

                logger.LogInformation("Two-factor cleanup removed {Count} record(s).", total);
            }
            catch(OperationCanceledException) when(cancellationToken.IsCancellationRequested) {
                throw;
            }
            catch(Exception ex) {
                // A failed run must not stop the worker; the next interval tries again.
                logger.LogError(ex, "Two-factor cleanup failed.");
            }
        }
    }
}
