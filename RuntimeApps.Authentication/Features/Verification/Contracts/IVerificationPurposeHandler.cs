using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Shared.Models;
namespace RuntimeApps.Authentication.Features.Verification.Contracts {
    /// <summary>
    /// Everything that differs between verification purposes, so the workflow itself has no purpose-specific branches.
    /// The library registers handlers for registration, password reset and email change. A purpose without a handler is
    /// completed by saving the user unchanged. Register a handler after <c>AddVerificationServices</c> to add a purpose or
    /// replace a built-in one: when two handlers share a purpose, the one registered last is used.
    /// </summary>
    public interface IVerificationPurposeHandler<TUser, TKey> where TKey : IEquatable<TKey> {
        VerificationPurpose Purpose { get; }

        /// <summary>
        /// When true, starting a request and completing one supersede the user's other pending requests of this
        /// purpose and channel, whatever their destination. Built-in purposes only; custom purposes are not matched.
        /// </summary>
        bool SupersedesOtherPendingRequests => false;

        /// <summary>
        /// Whether the request may still be used for this account. Called before a code is checked, resent or consumed.
        /// A false answer is reported as <see cref="VerificationErrorCodes.Unavailable"/>.
        /// </summary>
        bool IsRequestCurrent(TUser user, VerificationRequest<TKey> request) => true;

        /// <summary>The credential to deliver, or null to use <c>IVerificationCodeGenerator</c>.</summary>
        Task<string> CreateCredentialAsync(TUser user, VerificationRequest<TKey> request, CancellationToken cancellationToken) =>
            Task.FromResult<string>(null);

        VerificationDelivery GetDelivery(VerificationRequest<TKey> request) => VerificationDelivery.Default;

        /// <summary>
        /// Applies the outcome once the request has been consumed. It runs at most once per request. A failure leaves the
        /// request consumed, so the caller has to start again.
        /// </summary>
        Task<Result<TUser>> CompleteAsync(TUser user, VerificationRequest<TKey> request, CancellationToken cancellationToken);
    }
}
