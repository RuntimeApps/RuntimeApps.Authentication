using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using RuntimeApps.Authentication.Features.EmailChange.Contracts;
using RuntimeApps.Authentication.Features.EmailChange.Models;
using RuntimeApps.Authentication.Features.PasswordRecovery.Contracts;
using RuntimeApps.Authentication.Features.Reauthentication.Models;
using RuntimeApps.Authentication.Features.Reauthentication.Services;
using RuntimeApps.Authentication.Features.SessionRevocation.Contracts;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Features.Verification.Services;
using RuntimeApps.Authentication.Features.Verification.Services.PurposeHandlers;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
using System.Net.Mail;

namespace RuntimeApps.Authentication.Features.EmailChange.Services {
    /// <summary>
    /// Default <see cref="IEmailChangeService{TUser}"/>. The verification workflow does the sending and the one-time
    /// consumption; this service adds what is specific to changing the address of a signed-in account: fresh proof of
    /// control, the same-owner rule, answers that reveal nothing about other accounts, and ending the sessions.
    /// </summary>
    public sealed class EmailChangeService<TUser, TKey>(
        // The workflow type that also offers CheckAsync, which verifies a code without consuming it.
        IForgotPasswordVerificationWorkflow<TUser, TKey> verification,
        IUserEmailManager<TUser> emailManager,
        IUserLockoutManager<TUser> lockoutManager,
        Reauthenticator<TUser> reauthenticator,
        ILookupNormalizer normalizer,
        IOptions<VerificationOptions> options,
        TimeProvider timeProvider = null,
        ISessionRevocationService<TUser> sessionRevocation = null,
        IVerificationRequestStore<TKey> requestStore = null,
        IEmailChangeNotifier<TUser> notifier = null,
        ILogger<EmailChangeService<TUser, TKey>> logger = null,
        IOptions<EmailChangeOptions> emailChangeOptions = null,
        IAuthenticationEventPublisher eventPublisher = null): IEmailChangeService<TUser>
        where TUser : IdentityUser<TKey>
        where TKey : IEquatable<TKey> {
        private const int MaximumEmailLength = 256;
        private const int MaximumHandleLength = 128;
        private const int MaximumCodeLength = 64;
        private readonly VerificationOptions _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;
        private readonly bool _requireReauthentication = emailChangeOptions?.Value.RequireReauthentication ?? true;

        public async Task<Result<EmailChangeVerificationResponse>> StartAsync(TUser user,
                                                                              string newEmail,
                                                                              ReauthenticationModel reauthentication,
                                                                              CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(user);
            cancellationToken.ThrowIfCancellationRequested();

            if(!TryNormalizeInput(newEmail, out var email))
                return Failure<EmailChangeVerificationResponse>(ResultCode.BadRequest, "InvalidEmail", "Enter a valid email address.");

            if(await lockoutManager.IsLockedOutAsync(user))
                return Failure<EmailChangeVerificationResponse>(ResultCode.Locked, "AccountLocked", "The account is temporarily locked.");
            // Checked before anything depends on the new address, so only the account's owner gets any answer about it.
            // The application can turn this off (EmailChangeOptions.RequireReauthentication): the signed-in session then decides.
            if(_requireReauthentication && !await reauthenticator.IsReauthenticatedAsync(user, reauthentication, cancellationToken))
                return Failure<EmailChangeVerificationResponse>(ResultCode.Forbidden, "ReauthenticationRequired", "Re-authentication is required to change the email address.");

            if(string.Equals(normalizer.NormalizeEmail(user.Email ?? string.Empty), normalizer.NormalizeEmail(email), StringComparison.Ordinal))
                return Failure<EmailChangeVerificationResponse>(ResultCode.BadRequest, "EmailUnchanged", "The new email address is the same as the current one.");

            // An address that another account holds is answered like any other: a handle that never completes and no email.
            // Completion checks again, so a race between this lookup and the change cannot give the address to two accounts.
            cancellationToken.ThrowIfCancellationRequested();
            var holder = await emailManager.FindByEmailAsync(email);
            if(holder != null && !EqualityComparer<TKey>.Default.Equals(holder.Id, user.Id))
                return GenericResponse();

            var started = await verification.StartAsync(
                user, VerificationPurpose.EmailChange, VerificationChannel.Email, email, cancellationToken: cancellationToken);
            // The send limit is per destination, so reporting it would tell the caller that someone asked for this address.
            if(!started.Succeeded && started.ErrorCode == VerificationErrorCodes.RateLimited)
                return GenericResponse();
            if(!started.Succeeded)
                return Failure<EmailChangeVerificationResponse>(ResultCode.BadRequest, started.ErrorCode, started.ErrorDescription);

            return new Result<EmailChangeVerificationResponse>(new EmailChangeVerificationResponse {
                VerificationHandle = started.VerificationHandle,
                ExpiresAt = started.ExpiresAt!.Value
            });
        }

        public async Task<Result> VerifyAsync(TUser user,
                                              string verificationHandle,
                                              string code,
                                              CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(user);
            cancellationToken.ThrowIfCancellationRequested();
            if(string.IsNullOrWhiteSpace(verificationHandle) || verificationHandle.Length > MaximumHandleLength ||
               string.IsNullOrWhiteSpace(code) || code.Length > MaximumCodeLength)
                return InvalidChange();

            // Prove the code and who started the request without consuming it, so a code that reaches somebody else's session
            // is useless and does not burn the real owner's request.
            var check = await verification.CheckAsync(
                verificationHandle, code, VerificationPurpose.EmailChange, VerificationChannel.Email, cancellationToken);
            if(!check.Succeeded || !EqualityComparer<TKey>.Default.Equals(check.Data.Id, user.Id))
                return InvalidChange();

            var previousEmail = user.Email;
            var verified = await verification.VerifyAsync(
                verificationHandle, code, VerificationPurpose.EmailChange, VerificationChannel.Email, cancellationToken);
            if(!verified.Succeeded)
                return IsWorkflowRejection(verified) ? InvalidChange() : new Result(verified.Code, verified.Errors);

            // The event holds neither address. It is published before the cleanup, so the record exists even if that fails.
            await eventPublisher.PublishForAsync(new EmailChanged(EmailChangeInitiator.User), (object)verified.Data.Id);
            // The address has changed; finish ending the sessions even if the client disconnects now.
            if(sessionRevocation != null)
                await sessionRevocation.RevokeAllSessionsAsync(verified.Data, SessionRevocationReasons.EmailChanged, CancellationToken.None);
            await NotifyAsync(verified.Data, previousEmail, EmailChangeInitiator.User);
            return new Result();
        }

        public async Task<Result> SetEmailAsAdministratorAsync(TUser user, string newEmail, CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(user);
            cancellationToken.ThrowIfCancellationRequested();
            if(!TryNormalizeInput(newEmail, out var email))
                return new Result(ResultCode.BadRequest, Result.CreateErrors("InvalidEmail", "Enter a valid email address."));

            var sameAddress = string.Equals(normalizer.NormalizeEmail(user.Email ?? string.Empty), normalizer.NormalizeEmail(email), StringComparison.Ordinal);
            if(sameAddress && user.EmailConfirmed)
                return new Result();

            // The administrator is authorized, so a taken address is reported as such (409), unlike the self-service answer.
            cancellationToken.ThrowIfCancellationRequested();
            var holder = await emailManager.FindByEmailAsync(email);
            if(holder != null && !EqualityComparer<TKey>.Default.Equals(holder.Id, user.Id))
                return EmailInUse();

            var previousEmail = user.Email;
            var applied = await EmailChangeVerificationHandler<TUser, TKey>.ApplyAsync(emailManager, normalizer, user, email);
            if(!applied.Succeeded)
                return IsWorkflowRejection(applied) ? EmailInUse() : new Result(applied.Code, applied.Errors);

            // The address has changed: whatever the client does now, finish the cleanup. A change the owner had pending can
            // no longer be completed against the new state.
            await eventPublisher.PublishForAsync(new EmailChanged(EmailChangeInitiator.Administrator), (object)user.Id);
            if(requestStore != null)
                await requestStore.SupersedeOtherPendingAsync(user.Id, VerificationPurpose.EmailChange, VerificationChannel.Email, default, CancellationToken.None);
            if(sessionRevocation != null)
                await sessionRevocation.RevokeAllSessionsAsync(user, SessionRevocationReasons.EmailChanged, CancellationToken.None);
            await NotifyAsync(user, previousEmail, EmailChangeInitiator.Administrator);
            return new Result();
        }

        /// <summary>Best-effort: the change is already saved, so a failing notifier is logged and never reported.</summary>
        private async Task NotifyAsync(TUser user, string previousEmail, EmailChangeInitiator initiator) {
            if(notifier == null || string.IsNullOrWhiteSpace(previousEmail))
                return;
            try {
                await notifier.NotifyEmailChangedAsync(user, previousEmail, user.Email, initiator, CancellationToken.None);
            }
            catch(Exception exception) {
                logger?.LogWarning(exception, "The email change notification could not be sent.");
            }
        }

        private static Result EmailInUse() =>
            new(ResultCode.Conflict, Result.CreateErrors("EmailInUse", "The email address is already in use."));

        public async Task<Result<EmailChangeVerificationResponse>> ResendAsync(string verificationHandle, CancellationToken cancellationToken = default) {
            if(string.IsNullOrWhiteSpace(verificationHandle) || verificationHandle.Length > MaximumHandleLength)
                return Failure<EmailChangeVerificationResponse>(ResultCode.BadRequest, VerificationErrorCodes.InvalidHandle, "The verification request is invalid.");

            var resent = await verification.ResendAsync(
                verificationHandle, VerificationPurpose.EmailChange, VerificationChannel.Email, cancellationToken);
            if(!resent.Succeeded)
                return Failure<EmailChangeVerificationResponse>(ResultCode.BadRequest, resent.ErrorCode, resent.ErrorDescription);

            return new Result<EmailChangeVerificationResponse>(new EmailChangeVerificationResponse {
                VerificationHandle = resent.VerificationHandle,
                ExpiresAt = resent.ExpiresAt!.Value
            });
        }

        private Result<EmailChangeVerificationResponse> GenericResponse() =>
            new(new EmailChangeVerificationResponse {
                VerificationHandle = VerificationHandle.Create(),
                ExpiresAt = _timeProvider.GetUtcNow().Add(_options.CodeLifetime)
            });

        /// <summary>A plain address of a sensible length. A display name or a list of addresses is not an address.</summary>
        private static bool TryNormalizeInput(string input, out string email) {
            email = input?.Trim();
            if(string.IsNullOrEmpty(email) || email.Length > MaximumEmailLength)
                return false;
            return MailAddress.TryCreate(email, out var parsed) && string.Equals(parsed.Address, email, StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsWorkflowRejection(Result result) =>
            result.Errors != null && result.Errors.All(error =>
                error.Code is VerificationErrorCodes.Unavailable or VerificationErrorCodes.InvalidCode or VerificationErrorCodes.DestinationChanged);

        private static Result InvalidChange() =>
            new(ResultCode.BadRequest, Result.CreateErrors("InvalidEmailChange", "The email change request is invalid."));

        private static Result<T> Failure<T>(ResultCode code, string error, string description) =>
            new(code, Result.CreateErrors(error, description));
    }
}
