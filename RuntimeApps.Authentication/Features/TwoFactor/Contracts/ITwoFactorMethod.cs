using RuntimeApps.Authentication.Features.TwoFactor.Models;

namespace RuntimeApps.Authentication.Features.TwoFactor.Contracts {
    /// <summary>
    /// A second-factor method (authenticator app, email code, SMS code, ...). A method only answers
    /// "can this user use me" and "is this code valid for this user". The framework owns every
    /// security-critical rule around it: attempt counting, lockout, replay protection, challenge
    /// single-use, throttling and token issuance. Implementations must not duplicate those rules.
    /// </summary>
    /// <remarks>
    /// Identity APIs underneath do not accept cancellation tokens, so implementations should check the
    /// token before starting an operation and let an operation already started finish.
    /// Implementations must never log codes, keys or other secrets.
    /// </remarks>
    public interface ITwoFactorMethod<TUser> where TUser : class {
        /// <summary>
        /// Stable, unique method name used in routes and responses (for example "authenticator", "email", "sms").
        /// Must match <c>^[a-z][a-z0-9_-]{0,31}$</c>. Names are compared case-insensitively.
        /// </summary>
        string Name { get; }

        /// <summary>True when the code is delivered to the user (email, SMS) and <see cref="SendChallengeAsync"/> must be called first.</summary>
        bool IsDeliveryBased { get; }

        /// <summary>True when the user can currently complete a login challenge with this method.</summary>
        Task<bool> IsEnrolledAsync(TUser user, CancellationToken cancellationToken);

        /// <summary>
        /// True when enrollment of this method can start for the user (for example, a delivery method needs a confirmed
        /// email address or phone number). The framework checks it before <see cref="BeginEnrollmentAsync"/> and reports a
        /// client error instead of failing. The default is true.
        /// </summary>
        Task<bool> CanEnrollAsync(TUser user, CancellationToken cancellationToken) => Task.FromResult(true);

        /// <summary>Starts enrollment and returns method-specific data for the client. Must fail if the user is already enrolled.</summary>
        Task<TwoFactorEnrollmentInfo> BeginEnrollmentAsync(TUser user, CancellationToken cancellationToken);

        /// <summary>Checks the code that proves enrollment. Does not enable two-factor; the framework does that on success.</summary>
        Task<bool> ConfirmEnrollmentAsync(TUser user, string code, CancellationToken cancellationToken);

        /// <summary>
        /// Removes any stored enrollment data of this method for the user, so it can no longer answer a challenge and
        /// a later setup starts clean. The framework calls it on every method when two-factor is disabled, and on
        /// every other method when two-factor is first enabled, so a setup that was started but never confirmed can
        /// not count as enrolled. The default does nothing, which suits methods that keep no per-user secret.
        /// </summary>
        Task ClearEnrollmentAsync(TUser user, CancellationToken cancellationToken) => Task.CompletedTask;

        /// <summary>Delivers a fresh code to the user. Only called when <see cref="IsDeliveryBased"/> is true.</summary>
        Task SendChallengeAsync(TUser user, CancellationToken cancellationToken) =>
            throw new NotSupportedException($"The '{Name}' two-factor method does not deliver codes.");

        /// <summary>
        /// Returns the canonical form of a submitted code, or null when it is malformed. The framework uses the
        /// result for replay protection, so equivalent submissions (for example "123 456" and "123456") must map
        /// to the same string. The default removes whitespace and rejects empty input and codes longer than 32 characters.
        /// </summary>
        string NormalizeCode(string code) {
            if(string.IsNullOrWhiteSpace(code) || code.Length > 64)
                return null;
            var normalized = string.Concat(code.Where(c => !char.IsWhiteSpace(c)));
            return normalized.Length == 0 || normalized.Length > 32 ? null : normalized;
        }

        /// <summary>
        /// Checks a login code. Return false for any invalid, expired or malformed code; do not throw for bad input.
        /// Replay and attempt limits are enforced by the framework.
        /// </summary>
        Task<bool> VerifyAsync(TUser user, string code, CancellationToken cancellationToken);
    }
}
