using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using RuntimeApps.Authentication.Features.PasswordRecovery.Contracts;
using RuntimeApps.Authentication.Features.PasswordRecovery.Models;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Features.Verification.Services.PurposeHandlers;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
using System.Globalization;
namespace RuntimeApps.Authentication.Features.Verification.Services {
    public sealed class VerificationWorkflowService<TUser, TKey>: IForgotPasswordVerificationWorkflow<TUser, TKey>
        where TUser : IdentityUser<TKey>
        where TKey : IEquatable<TKey> {
        private readonly IVerificationRequestStore<TKey> _store;
        private readonly IVerificationCodeGenerator<TUser, TKey> _generator;
        private readonly IVerificationCodeVerifier<TKey> _verifier;
        private readonly IVerificationSender<TUser, TKey> _sender;
        private readonly IUserManager<TUser> _userManager;
        private readonly ILookupNormalizer _normalizer;
        private readonly VerificationOptions _options;
        private readonly Dictionary<VerificationPurpose, IVerificationPurposeHandler<TUser, TKey>> _handlers;
        private readonly IVerificationPurposeHandler<TUser, TKey> _fallbackHandler;
        private readonly TimeProvider _timeProvider;
        private readonly IAuthenticationEventPublisher _events;

        public VerificationWorkflowService(IVerificationRequestStore<TKey> store,
                                           IVerificationCodeGenerator<TUser, TKey> generator,
                                           IVerificationCodeVerifier<TKey> verifier,
                                           IVerificationSender<TUser, TKey> sender,
                                           IUserManager<TUser> userManager,
                                           IUserPasswordManager<TUser> passwordManager,
                                           ILookupNormalizer normalizer,
                                           IOptions<VerificationOptions> options,
                                           IOptions<ForgotPasswordOptions> forgotOptions,
                                           TimeProvider timeProvider = null,
                                           IEnumerable<IVerificationPurposeHandler<TUser, TKey>> purposeHandlers = null,
                                           IAuthenticationEventPublisher eventPublisher = null) {
            _events = eventPublisher;
            _store = store ?? throw new ArgumentNullException(nameof(store));
            _generator = generator ?? throw new ArgumentNullException(nameof(generator));
            _verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));
            _sender = sender ?? throw new ArgumentNullException(nameof(sender));
            _userManager = userManager ?? throw new ArgumentNullException(nameof(userManager));
            ArgumentNullException.ThrowIfNull(passwordManager);
            _normalizer = normalizer ?? throw new ArgumentNullException(nameof(normalizer));
            _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
            ArgumentNullException.ThrowIfNull(forgotOptions);
            _options.Validate();
            _timeProvider = timeProvider ?? TimeProvider.System;
            _fallbackHandler = new FallbackVerificationPurposeHandler<TUser, TKey>(userManager);

            // Built-in handlers first, so a workflow created without a handler list behaves as it always did. Handlers
            // that are supplied (dependency injection supplies the registered ones) replace them; the last one wins.
            _handlers = new Dictionary<VerificationPurpose, IVerificationPurposeHandler<TUser, TKey>> {
                [VerificationPurpose.Registration] = new RegistrationVerificationHandler<TUser, TKey>(userManager, normalizer),
                [VerificationPurpose.PasswordReset] = new PasswordResetVerificationHandler<TUser, TKey>(passwordManager, normalizer, forgotOptions)
            };
            if(userManager is IUserEmailManager<TUser> emailManager)
                _handlers[VerificationPurpose.EmailChange] = new EmailChangeVerificationHandler<TUser, TKey>(emailManager, normalizer);
            if(purposeHandlers != null) {
                foreach(var handler in purposeHandlers)
                    _handlers[handler.Purpose] = handler;
            }
        }

        private IVerificationPurposeHandler<TUser, TKey> HandlerFor(VerificationPurpose purpose) =>
            _handlers.TryGetValue(purpose, out var handler) ? handler : _fallbackHandler;

        public async Task<VerificationOperationResult> StartAsync(TUser user,
                                                                  VerificationPurpose purpose,
                                                                  VerificationChannel channel,
                                                                  string destination,
                                                                  string customPurpose = null,
                                                                  string customChannel = null,
                                                                  CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(user);
            ArgumentException.ThrowIfNullOrWhiteSpace(destination);
            _options.Validate();

            var now = _timeProvider.GetUtcNow();
            var normalizedDestination = channel == VerificationChannel.Email
                ? _normalizer.NormalizeEmail(destination.Trim())
                : destination.Trim();
            var handle = VerificationHandle.Create();
            var request = new VerificationRequest<TKey> {
                UserId = user.Id,
                Purpose = purpose,
                Channel = channel,
                CustomPurpose = customPurpose,
                CustomChannel = customChannel,
                Destination = destination.Trim(),
                NormalizedDestination = normalizedDestination,
                PublicHandleHash = VerificationHandle.ComputeHash(handle),
                CodeVerifier = string.Empty,
                CodeVersion = 0,
                FailedAttempts = 0,
                SendCount = 1,
                CreatedAt = now,
                LastSentAt = now,
                ExpiresAt = now.Add(_options.CodeLifetime),
                Status = VerificationRequestStatus.Pending
            };

            bool requestCreated;
            try {
                requestCreated = await _store.TryCreateAsync(
                    request, now.AddHours(-1), _options.MaximumSendsPerHour, cancellationToken);
            }
            catch(OperationCanceledException) when(cancellationToken.IsCancellationRequested) {
                // A relational commit may win the race with cancellation. If the request is
                // present, finish its verifier and delivery so it is not left unusable.
                var persisted = await _store.FindByHandleHashAsync(request.PublicHandleHash, CancellationToken.None);
                if(persisted == null)
                    throw;
                request = persisted;
                requestCreated = true;
            }

            if(!requestCreated)
                return VerificationOperationResult.Failure(VerificationErrorCodes.RateLimited, "The verification send limit has been reached.");

            // The request is now persisted. Complete verifier setup and delivery even if the
            // HTTP request is aborted so we do not leave a pending handle with no credential.
            var credential = await CreateCredentialAsync(user, request, handle, CancellationToken.None);
            if(string.IsNullOrWhiteSpace(credential))
                return VerificationOperationResult.Failure(VerificationErrorCodes.CodeGenerationFailed, "A verification credential could not be generated.");
            var protectedVerifier = _verifier.CreateVerifier(credential, request);
            if(!await _store.TrySetInitialVerifierAsync(request.Id, protectedVerifier, now, request.ExpiresAt, CancellationToken.None))
                return VerificationOperationResult.Failure(VerificationErrorCodes.Unavailable, "The verification request could not be initialized.");

            // The new request is usable now, so the older ones can end. Doing it after creation means a request that was
            // refused by the send limit never costs the user the one they already have.
            if(HandlerFor(purpose).SupersedesOtherPendingRequests)
                await _store.SupersedeOtherPendingAsync(user.Id, purpose, channel, request.Id, CancellationToken.None);

            var context = CreateContext(user, request, handle, credential);
            await _sender.SendAsync(context, credential, request.ExpiresAt, CancellationToken.None);
            await _events.PublishForAsync(new VerificationStarted(purpose, channel), (object)user.Id);
            return VerificationOperationResult.Success(handle, request.ExpiresAt);
        }

        public async Task<VerificationOperationResult> ResendAsync(string verificationHandle,
                                                                   VerificationPurpose expectedPurpose,
                                                                   VerificationChannel expectedChannel,
                                                                   CancellationToken cancellationToken = default) {
            if(string.IsNullOrWhiteSpace(verificationHandle))
                return VerificationOperationResult.Failure(VerificationErrorCodes.InvalidHandle, "The verification request is invalid.");

            var request = await _store.FindByHandleHashAsync(VerificationHandle.ComputeHash(verificationHandle), cancellationToken);
            var now = _timeProvider.GetUtcNow();
            if(request == null || request.Status != VerificationRequestStatus.Pending ||
               request.Purpose != expectedPurpose || request.Channel != expectedChannel || request.ExpiresAt <= now)
                return VerificationOperationResult.Failure(VerificationErrorCodes.Unavailable, "The verification request is unavailable.");

            var user = await _userManager.FindByIdAsync(Convert.ToString(request.UserId, CultureInfo.InvariantCulture));
            if(user == null || !HandlerFor(request.Purpose).IsRequestCurrent(user, request))
                return VerificationOperationResult.Failure(VerificationErrorCodes.Unavailable, "The verification request is unavailable.");

            var credential = await CreateCredentialAsync(user, request, verificationHandle, cancellationToken);
            if(string.IsNullOrWhiteSpace(credential))
                return VerificationOperationResult.Failure(VerificationErrorCodes.CodeGenerationFailed, "A verification credential could not be generated.");
            var newVerifier = _verifier.CreateVerifier(credential, request);
            var expiresAt = now.Add(_options.CodeLifetime);
            bool resendCommitted;
            try {
                resendCommitted = await _store.TryResendAsync(request.Id, request.CodeVersion, newVerifier, now, expiresAt,
                    _options.ResendCooldown, now.AddHours(-1), _options.MaximumSendsPerHour, cancellationToken);
            }
            catch(OperationCanceledException) when(cancellationToken.IsCancellationRequested) {
                // If the atomic version update committed while cancellation was racing with
                // the database response, finish delivery using the credential for that version.
                var persisted = await _store.FindByHandleHashAsync(
                    request.PublicHandleHash, CancellationToken.None);
                resendCommitted = persisted?.Status == VerificationRequestStatus.Pending &&
                    persisted.CodeVersion == request.CodeVersion + 1 && persisted.LastSentAt == now;
                if(!resendCommitted)
                    throw;
            }

            if(!resendCommitted)
                return VerificationOperationResult.Failure(VerificationErrorCodes.ResendUnavailable, "The verification request cannot be resent yet.");

            // The verifier/version update is committed; delivery is essential follow-through.
            await _sender.SendAsync(CreateContext(user, request, verificationHandle, credential), credential, expiresAt, CancellationToken.None);
            await _events.PublishForAsync(new VerificationStarted(request.Purpose, request.Channel), (object)user.Id);
            return VerificationOperationResult.Success(verificationHandle, expiresAt);
        }

        public async Task<Result<TUser>> CheckAsync(string verificationHandle,
                                                    string credential,
                                                    VerificationPurpose expectedPurpose,
                                                    VerificationChannel expectedChannel,
                                                    CancellationToken cancellationToken = default) {
            if(string.IsNullOrWhiteSpace(verificationHandle) || string.IsNullOrWhiteSpace(credential))
                return await FailedAsync(expectedPurpose, expectedChannel, VerificationErrorCodes.InvalidCode, null, "The verification credential is invalid.");

            var request = await _store.FindByHandleHashAsync(
                VerificationHandle.ComputeHash(verificationHandle), cancellationToken);
            var now = _timeProvider.GetUtcNow();
            if(!IsUsable(request, expectedPurpose, expectedChannel, now))
                return await FailedAsync(expectedPurpose, expectedChannel, VerificationErrorCodes.Unavailable, request, "The verification request is unavailable.");

            if(!_verifier.Verify(credential, request)) {
                await _store.TryIncrementFailedAttemptsAsync(
                    request.Id, request.CodeVersion, _options.MaximumFailedAttempts, now, cancellationToken);
                return await FailedAsync(expectedPurpose, expectedChannel, VerificationErrorCodes.InvalidCode, request, "The verification credential is invalid.");
            }

            var user = await _userManager.FindByIdAsync(Convert.ToString(request.UserId, CultureInfo.InvariantCulture));
            if(user == null || !HandlerFor(request.Purpose).IsRequestCurrent(user, request))
                return await FailedAsync(expectedPurpose, expectedChannel, VerificationErrorCodes.Unavailable, request, "The verification request is unavailable.");

            // The credential is only checked here; nothing is consumed, so there is no success event until VerifyAsync.
            return new Result<TUser>(user);
        }

        public async Task<Result<TUser>> VerifyAsync(string verificationHandle,
                                                     string code,
                                                     VerificationPurpose expectedPurpose,
                                                     VerificationChannel expectedChannel,
                                                     CancellationToken cancellationToken = default) {
            if(string.IsNullOrWhiteSpace(verificationHandle) || string.IsNullOrWhiteSpace(code))
                return await FailedAsync(expectedPurpose, expectedChannel, VerificationErrorCodes.InvalidCode, null, "The verification code is invalid.");

            var request = await _store.FindByHandleHashAsync(VerificationHandle.ComputeHash(verificationHandle), cancellationToken);
            var now = _timeProvider.GetUtcNow();
            if(!IsUsable(request, expectedPurpose, expectedChannel, now))
                return await FailedAsync(expectedPurpose, expectedChannel, VerificationErrorCodes.Unavailable, request, "The verification request is unavailable.");

            if(!_verifier.Verify(code, request)) {
                await _store.TryIncrementFailedAttemptsAsync(request.Id, request.CodeVersion,
                    _options.MaximumFailedAttempts, now, cancellationToken);
                return await FailedAsync(expectedPurpose, expectedChannel, VerificationErrorCodes.InvalidCode, request, "The verification code is invalid.");
            }

            var handler = HandlerFor(request.Purpose);
            var user = await _userManager.FindByIdAsync(Convert.ToString(request.UserId, CultureInfo.InvariantCulture));
            if(user == null || !handler.IsRequestCurrent(user, request))
                return await FailedAsync(expectedPurpose, expectedChannel, VerificationErrorCodes.Unavailable, request, "The verification request is unavailable.");

            // The conditional update is the one-time guarantee: when requests race, exactly one consumes it.
            if(!await _store.TryConsumeAsync(request.Id, request.CodeVersion, now, cancellationToken))
                return await FailedAsync(expectedPurpose, expectedChannel, VerificationErrorCodes.Unavailable, request, "The verification request is unavailable.");

            // The request is spent, so its outcome is applied even if the HTTP request is aborted from here on.
            var completion = await handler.CompleteAsync(user, request, CancellationToken.None);
            if(completion.Succeeded && handler.SupersedesOtherPendingRequests)
                await _store.SupersedeOtherPendingAsync(request.UserId, request.Purpose, request.Channel, request.Id, CancellationToken.None);
            // A handler's own error text is never copied into an event; the reason is the fixed code.
            await _events.PublishForAsync(
                completion.Succeeded
                    ? new VerificationSucceeded(request.Purpose, request.Channel)
                    : new VerificationFailed(request.Purpose, request.Channel, VerificationErrorCodes.Unavailable),
                (object)request.UserId);
            return completion;
        }

        /// <summary>
        /// Publishes the audit-only failure, then returns the unchanged client-facing failure. The subject is set only when the
        /// handle matched a stored request.
        /// </summary>
        private async Task<Result<TUser>> FailedAsync(VerificationPurpose purpose,
                                                      VerificationChannel channel,
                                                      string code,
                                                      VerificationRequest<TKey> request,
                                                      string description) {
            await _events.PublishForAsync(new VerificationFailed(purpose, channel, code), request == null ? null : (object)request.UserId);
            return Failure(code, description);
        }

        private static bool IsUsable(VerificationRequest<TKey> request,
                                     VerificationPurpose expectedPurpose,
                                     VerificationChannel expectedChannel,
                                     DateTimeOffset now) =>
            request != null && request.Status == VerificationRequestStatus.Pending &&
            request.Purpose == expectedPurpose && request.Channel == expectedChannel && request.ExpiresAt > now;

        private async Task<string> CreateCredentialAsync(TUser user,
                                                         VerificationRequest<TKey> request,
                                                         string handle,
                                                         CancellationToken cancellationToken) {
            var credential = await HandlerFor(request.Purpose).CreateCredentialAsync(user, request, cancellationToken);
            if(credential != null)
                return credential;
            return await _generator.GenerateAsync(
                CreateContext(user, request, handle, null), _options, cancellationToken);
        }

        private VerificationCodeContext<TUser, TKey> CreateContext(TUser user,
                                                                   VerificationRequest<TKey> request,
                                                                   string handle,
                                                                   string credential) {
            var delivery = HandlerFor(request.Purpose).GetDelivery(request) ?? VerificationDelivery.Default;
            return new VerificationCodeContext<TUser, TKey> {
                User = user,
                UserId = user.Id,
                RequestId = request.Id,
                Purpose = request.Purpose,
                Channel = request.Channel,
                CustomPurpose = request.CustomPurpose,
                CustomChannel = request.CustomChannel,
                Destination = request.Destination,
                VerificationHandle = delivery.IncludeHandle ? handle : null,
                TokenGeneratorType = delivery.TokenType,
                FrontendResetUrl = delivery.FrontendUrl
            };
        }

        private static Result<TUser> Failure(string code, string description) =>
            new(ResultCode.BadRequest, Result.CreateErrors(code, description));
    }
}
