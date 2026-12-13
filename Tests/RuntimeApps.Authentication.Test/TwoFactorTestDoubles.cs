using Microsoft.AspNetCore.Identity;
using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Models;

namespace RuntimeApps.Authentication.Test {
    /// <summary>Configurable second-factor method for service tests.</summary>
    public sealed class FakeTwoFactorMethod(string name, bool deliveryBased = false): ITwoFactorMethod<IdentityUser<int>> {
        public string Name => name;
        public bool IsDeliveryBased => deliveryBased;
        public bool Enrolled { get; set; } = true;
        public bool CanEnroll { get; set; } = true;
        public string ValidCode { get; set; } = "111111";
        public int VerifyCalls { get; private set; }
        public Exception VerifyException { get; set; }
        public Exception BeginException { get; set; }
        public int BeginCalls { get; private set; }
        public int ClearCalls { get; private set; }
        public Action OnClear { get; set; }
        /// <summary>When true, NormalizeCode strips spaces and hyphens like the real authenticator method.</summary>
        public bool NormalizeAsDigits { get; set; }

        public string NormalizeCode(string code) {
            if(string.IsNullOrWhiteSpace(code) || code.Length > 64)
                return null;
            var normalized = string.Concat(code.Where(c => !char.IsWhiteSpace(c) && !(NormalizeAsDigits && c == '-')));
            return normalized.Length == 0 || normalized.Length > 32 ? null : normalized;
        }

        public Task<bool> IsEnrolledAsync(IdentityUser<int> user, CancellationToken cancellationToken) => Task.FromResult(Enrolled);

        public Task<bool> CanEnrollAsync(IdentityUser<int> user, CancellationToken cancellationToken) => Task.FromResult(CanEnroll);

        public Task<TwoFactorEnrollmentInfo> BeginEnrollmentAsync(IdentityUser<int> user, CancellationToken cancellationToken) {
            if(BeginException != null)
                throw BeginException;
            BeginCalls++;
            return Task.FromResult(new TwoFactorEnrollmentInfo(name, new Dictionary<string, string> { ["sharedKey"] = "SECRET-KEY" }));
        }

        public Task ClearEnrollmentAsync(IdentityUser<int> user, CancellationToken cancellationToken) {
            ClearCalls++;
            OnClear?.Invoke();
            return Task.CompletedTask;
        }

        public int ConfirmCalls { get; private set; }

        public Task<bool> ConfirmEnrollmentAsync(IdentityUser<int> user, string code, CancellationToken cancellationToken) {
            ConfirmCalls++;
            return Task.FromResult(code == ValidCode);
        }

        public int SendCalls { get; private set; }
        public Exception SendException { get; set; }

        public Task SendChallengeAsync(IdentityUser<int> user, CancellationToken cancellationToken) {
            SendCalls++;
            if(SendException != null)
                throw SendException;
            return Task.CompletedTask;
        }

        public Task<bool> VerifyAsync(IdentityUser<int> user, string code, CancellationToken cancellationToken) {
            VerifyCalls++;
            if(VerifyException != null)
                throw VerifyException;
            return Task.FromResult(code == ValidCode);
        }
    }

    /// <summary>Time provider whose clock the test controls.</summary>
    public sealed class TestClock(DateTimeOffset now): TimeProvider {
        public DateTimeOffset Now { get; set; } = now;
        public void Advance(TimeSpan by) => Now += by;
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
