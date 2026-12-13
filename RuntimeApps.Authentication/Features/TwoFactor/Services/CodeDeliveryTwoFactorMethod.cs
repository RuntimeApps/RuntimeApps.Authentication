using RuntimeApps.Authentication.Features.TwoFactor.Contracts;
using RuntimeApps.Authentication.Features.TwoFactor.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using System.Text;

namespace RuntimeApps.Authentication.Features.TwoFactor.Services {
    /// <summary>
    /// Base class for second factors where a code is delivered to the user, such as email or SMS. A subclass supplies
    /// only its name, the Identity token provider that generates the codes, whether the user's destination is confirmed,
    /// and the actual delivery. Codes are produced and checked by the Identity token provider, so they are never stored
    /// by this library. Attempt counting, lockout, replay protection, challenge single-use and send throttling are
    /// owned by the framework and must not be reimplemented in a subclass.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A user is enrolled in a delivery method only after confirming it: confirmation stores a marker (an Identity user
    /// token), so a verified email address alone never makes the user a candidate for an email second factor. The marker
    /// is removed by <see cref="ClearEnrollmentAsync"/>. The method counts as enrolled only while two-factor is on, the
    /// marker exists, and the destination is still confirmed.
    /// </para>
    /// <para>
    /// Codes from the stock Identity email and phone providers are time based and tied to the user's security stamp, so a
    /// resend within the same time window produces the same code. Subclasses must never log the code.
    /// </para>
    /// </remarks>
    public abstract class CodeDeliveryTwoFactorMethod<TUser>(
        IUserTwoFactorManager<TUser> twoFactorManager,
        IUserTokenManager<TUser> tokenManager): ITwoFactorMethod<TUser> where TUser : class {
        private const string MarkerProvider = "RuntimeApps.TwoFactor";
        private const string MarkerValue = "1";

        /// <inheritdoc />
        public abstract string Name { get; }

        /// <summary>The registered Identity token provider that generates and checks the codes, for example "Email" or "Phone". Checked at startup.</summary>
        public abstract string TokenProvider { get; }

        /// <summary>
        /// The longest time a delivered code can still be accepted. The used-code ledger must keep a used code at least this
        /// long (<c>TwoFactorOptions.UsedCodeRetention</c>), or a code could be replayed; startup fails otherwise. The default
        /// is nine minutes, which covers the stock Identity email and phone providers (three-minute steps, two steps of
        /// tolerance). Override it when a custom token provider accepts codes for longer.
        /// </summary>
        public virtual TimeSpan CodeValidity => TimeSpan.FromMinutes(9);

        /// <summary>Number of digits in a code. The stock Identity providers use six.</summary>
        protected virtual int CodeLength => 6;

        /// <summary>True when the user has a confirmed destination (verified email address or phone number) to deliver to.</summary>
        protected abstract Task<bool> IsDestinationConfirmedAsync(TUser user, CancellationToken cancellationToken);

        /// <summary>Delivers <paramref name="code"/> to the user's confirmed destination. Must not log the code.</summary>
        protected abstract Task DeliverAsync(TUser user, string code, CancellationToken cancellationToken);

        public bool IsDeliveryBased => true;

        private string MarkerName => $"{Name}.enrolled";

        public virtual async Task<bool> IsEnrolledAsync(TUser user, CancellationToken cancellationToken) {
            ArgumentNullException.ThrowIfNull(user);
            cancellationToken.ThrowIfCancellationRequested();
            return await twoFactorManager.GetTwoFactorEnabledAsync(user)
                && await HasMarkerAsync(user)
                && await IsDestinationConfirmedAsync(user, cancellationToken);
        }

        public virtual Task<bool> CanEnrollAsync(TUser user, CancellationToken cancellationToken) {
            ArgumentNullException.ThrowIfNull(user);
            cancellationToken.ThrowIfCancellationRequested();
            return IsDestinationConfirmedAsync(user, cancellationToken);
        }

        /// <summary>Sends a code to the confirmed destination. The enrollment is only recorded by <see cref="ConfirmEnrollmentAsync"/>.</summary>
        public virtual async Task<TwoFactorEnrollmentInfo> BeginEnrollmentAsync(TUser user, CancellationToken cancellationToken) {
            ArgumentNullException.ThrowIfNull(user);
            cancellationToken.ThrowIfCancellationRequested();
            if(await IsEnrolledAsync(user, cancellationToken))
                throw new InvalidOperationException($"The '{Name}' method is already enrolled for this user.");
            if(!await IsDestinationConfirmedAsync(user, cancellationToken))
                throw new InvalidOperationException($"The '{Name}' method has no confirmed destination for this user.");

            await GenerateAndDeliverAsync(user, cancellationToken);
            // Nothing secret is returned: the code only travels through the delivery channel.
            return new TwoFactorEnrollmentInfo(Name, new Dictionary<string, string>());
        }

        public virtual async Task<bool> ConfirmEnrollmentAsync(TUser user, string code, CancellationToken cancellationToken) {
            ArgumentNullException.ThrowIfNull(user);
            cancellationToken.ThrowIfCancellationRequested();
            var normalized = NormalizeCode(code);
            if(normalized == null || !await IsDestinationConfirmedAsync(user, cancellationToken))
                return false;
            if(!await twoFactorManager.VerifyTwoFactorTokenAsync(user, TokenProvider, normalized))
                return false;

            cancellationToken.ThrowIfCancellationRequested();
            var result = await tokenManager.SetAuthenticationTokenAsync(user, MarkerProvider, MarkerName, MarkerValue);
            if(!result.Succeeded)
                throw new InvalidOperationException($"The '{Name}' enrollment could not be saved.");
            return true;
        }

        public virtual async Task ClearEnrollmentAsync(TUser user, CancellationToken cancellationToken) {
            ArgumentNullException.ThrowIfNull(user);
            cancellationToken.ThrowIfCancellationRequested();
            if(!await HasMarkerAsync(user))
                return;
            var result = await tokenManager.RemoveAuthenticationTokenAsync(user, MarkerProvider, MarkerName);
            if(!result.Succeeded)
                throw new InvalidOperationException($"The '{Name}' enrollment could not be cleared.");
        }

        /// <summary>Delivers a fresh code to an enrolled user. Throttling is applied by the caller; this only guards enrollment.</summary>
        public virtual async Task SendChallengeAsync(TUser user, CancellationToken cancellationToken) {
            ArgumentNullException.ThrowIfNull(user);
            cancellationToken.ThrowIfCancellationRequested();
            if(!await IsEnrolledAsync(user, cancellationToken))
                throw new InvalidOperationException($"The '{Name}' method is not enrolled for this user.");
            await GenerateAndDeliverAsync(user, cancellationToken);
        }

        /// <summary>Removes spaces and hyphens; returns null unless exactly <see cref="CodeLength"/> ASCII digits remain.</summary>
        public virtual string NormalizeCode(string code) {
            if(string.IsNullOrWhiteSpace(code) || code.Length > 32)
                return null;
            var builder = new StringBuilder(CodeLength);
            foreach(var c in code) {
                if(c is ' ' or '-')
                    continue;
                if(c is < '0' or > '9')
                    return null;
                builder.Append(c);
            }
            return builder.Length == CodeLength ? builder.ToString() : null;
        }

        public virtual async Task<bool> VerifyAsync(TUser user, string code, CancellationToken cancellationToken) {
            ArgumentNullException.ThrowIfNull(user);
            cancellationToken.ThrowIfCancellationRequested();
            var normalized = NormalizeCode(code);
            if(normalized == null || !await IsEnrolledAsync(user, cancellationToken))
                return false;
            return await twoFactorManager.VerifyTwoFactorTokenAsync(user, TokenProvider, normalized);
        }

        private async Task<bool> HasMarkerAsync(TUser user) =>
            string.Equals(await tokenManager.GetAuthenticationTokenAsync(user, MarkerProvider, MarkerName), MarkerValue, StringComparison.Ordinal);

        private async Task GenerateAndDeliverAsync(TUser user, CancellationToken cancellationToken) {
            var code = await twoFactorManager.GenerateTwoFactorTokenAsync(user, TokenProvider);
            if(string.IsNullOrEmpty(code))
                throw new InvalidOperationException($"The '{Name}' code could not be generated.");
            cancellationToken.ThrowIfCancellationRequested();
            await DeliverAsync(user, code, cancellationToken);
        }
    }
}
