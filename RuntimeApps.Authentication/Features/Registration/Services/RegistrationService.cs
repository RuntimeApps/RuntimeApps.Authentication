using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using RuntimeApps.Authentication.Features.Registration.Contracts;
using RuntimeApps.Authentication.Features.Registration.Models;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Features.Verification.Services;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
namespace RuntimeApps.Authentication.Features.Registration.Services {
    public sealed class RegistrationService<TUser, TKey>: IRegistrationService<TUser, TKey>
        where TUser : IdentityUser<TKey>, new()
        where TKey : IEquatable<TKey> {
        private readonly IUserManager<TUser> _userManager;
        private readonly IUserEmailManager<TUser> _emailManager;
        private readonly IVerificationWorkflowService<TUser, TKey> _verification;
        private readonly IUserAccountService<TUser> _accountService;
        private readonly IEnumerable<IPasswordValidator<TUser>> _passwordValidators;
        private readonly UserManager<TUser> _identityUserManager;
        private readonly VerificationOptions _options;
        private readonly TimeProvider _timeProvider;
        private readonly IAuthenticationEventPublisher _events;
        private readonly ILogger _logger;

        public RegistrationService(IUserManager<TUser> userManager,
                                   IUserEmailManager<TUser> emailManager,
                                   IVerificationWorkflowService<TUser, TKey> verification,
                                   IUserAccountService<TUser> accountService,
                                   IEnumerable<IPasswordValidator<TUser>> passwordValidators,
                                   UserManager<TUser> identityUserManager,
                                   IOptions<VerificationOptions> options,
                                   TimeProvider timeProvider = null,
                                   IAuthenticationEventPublisher eventPublisher = null,
                                   ILogger<RegistrationService<TUser, TKey>> logger = null) {
            _logger = logger ?? NullLogger<RegistrationService<TUser, TKey>>.Instance;
            _events = eventPublisher;
            _userManager = userManager;
            _emailManager = emailManager;
            _verification = verification;
            _accountService = accountService;
            _passwordValidators = passwordValidators ?? throw new ArgumentNullException(nameof(passwordValidators));
            _identityUserManager = identityUserManager ?? throw new ArgumentNullException(nameof(identityUserManager));
            _options = options.Value;
            _timeProvider = timeProvider ?? TimeProvider.System;
        }

        public async Task<Result<RegistrationVerificationResponse>> RegisterAsync(TUser user, string password, CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(user);
            cancellationToken.ThrowIfCancellationRequested();
            if(string.IsNullOrWhiteSpace(user.Email) || string.IsNullOrEmpty(password))
                return Failure("InvalidRegistration", "Email and password are required.");

            if(string.IsNullOrWhiteSpace(user.UserName))
                user.UserName = user.Email;

            // Check the password policy before anything depends on whether the account exists. Otherwise a weak
            // password is rejected for a new email address but accepted (202) for a registered one, which tells the
            // caller which addresses have accounts.
            if(_options.ValidatePasswordBeforeAccountLookup) {
                var rejected = await ValidatePasswordAsync(user, password);
                if(rejected != null)
                    return new Result<RegistrationVerificationResponse>(ResultCode.BadRequest, rejected);
                cancellationToken.ThrowIfCancellationRequested();
            }

            var existingUser = await _emailManager.FindByEmailAsync(user.Email);
            cancellationToken.ThrowIfCancellationRequested();
            // Do not create or modify confirmed accounts. Keep the response indistinguishable
            // from a pending registration to avoid exposing whether an email is registered.
            if(existingUser?.EmailConfirmed == true)
                return GenericResponse();

            var submitted = user;
            string pendingPasswordHash = null;
            if(existingUser != null) {
                // Identity never sees this password: the account is reused and the new password is stored further down,
                // so the policy has to be applied here when the check before the lookup is turned off.
                if(!_options.ValidatePasswordBeforeAccountLookup) {
                    var rejected = await ValidatePasswordAsync(submitted, password);
                    if(rejected != null)
                        return new Result<RegistrationVerificationResponse>(ResultCode.BadRequest, rejected);
                }
                var hasher = _identityUserManager.PasswordHasher
                    ?? throw new InvalidOperationException("The Identity user manager has no password hasher.");
                pendingPasswordHash = hasher.HashPassword(existingUser, password);
                user = existingUser;
            }
            else {
                user.EmailConfirmed = false;
                var createResult = await _userManager.CreateAsync(user, password);
                if(!createResult.Succeeded) {
                    // Duplicate identifiers are intentionally indistinguishable from the
                    // generic confirmed-account response. This also covers races between
                    // the initial lookup and Identity's uniqueness check.
                    if(createResult.Errors.Any(error => error.Code is "DuplicateEmail" or "DuplicateUserName"))
                        return GenericResponse();
                    return new Result<RegistrationVerificationResponse>(ResultCode.BadRequest, createResult.Errors);
                }
                // Only a created account is a registration. A pending account that is reused, and the generic answer for a
                // confirmed one, publish nothing here, so the events never reveal which addresses already exist.
                await _events.PublishForAsync(new UserRegistered(), (object)user.Id);
            }

            user.EmailConfirmed = false;
            VerificationOperationResult verificationResult;
            try {
                verificationResult = await _verification.StartAsync(
                    user, VerificationPurpose.Registration, VerificationChannel.Email, user.Email,
                    cancellationToken: cancellationToken);
            }
            catch(OperationCanceledException) when(cancellationToken.IsCancellationRequested) {
                throw;
            }
            catch(Exception exception) {
                // A failing sender must not make a new address answer differently from a registered one, which gets
                // the generic answer without any send. The account keeps its data: nobody received a code for the
                // request that failed, and the earlier codes for this address no longer work.
                _logger.LogError(exception, "Registration verification could not be started or delivered.");
                return GenericResponse();
            }

            // A refused attempt leaves the account exactly as it was: it created no request, so the code that is still
            // valid belongs to the registration that the account was last brought in line with.
            if(!verificationResult.Succeeded && verificationResult.ErrorCode == VerificationErrorCodes.RateLimited)
                return GenericResponse();

            if(!verificationResult.Succeeded)
                return Failure(verificationResult.ErrorCode, verificationResult.ErrorDescription);

            // The new request has superseded every earlier one for this address, so the codes mailed before it no longer
            // work. Only now does the account take this registration's password and profile, which is why the caller
            // that receives this handle is the one whose password the account holds. If that cannot be guaranteed, the
            // caller gets an answer with no usable handle.
            if(!await TryBringPendingAccountInLineAsync(user, existingUser != null ? submitted : null, pendingPasswordHash))
                return GenericResponse();

            return new Result<RegistrationVerificationResponse>(new RegistrationVerificationResponse {
                VerificationHandle = verificationResult.VerificationHandle,
                ExpiresAt = verificationResult.ExpiresAt!.Value
            });
        }

        public async Task<Result<TUser, Token>> VerifyAsync(string verificationHandle, string code, CancellationToken cancellationToken = default) {
            var verificationResult = await _verification.VerifyAsync(
                verificationHandle, code, VerificationPurpose.Registration, VerificationChannel.Email, cancellationToken);
            if(!verificationResult.Succeeded)
                return new Result<TUser, Token>(verificationResult.Code, verificationResult.Errors);

            return await _accountService.CompleteRegistrationAsync(verificationResult.Data, cancellationToken);
        }

        public async Task<Result<RegistrationVerificationResponse>> ResendAsync(string verificationHandle, CancellationToken cancellationToken = default) {
            var result = await _verification.ResendAsync(
                verificationHandle, VerificationPurpose.Registration, VerificationChannel.Email, cancellationToken);
            if(!result.Succeeded)
                return Failure(result.ErrorCode, result.ErrorDescription);

            return new Result<RegistrationVerificationResponse>(new RegistrationVerificationResponse {
                VerificationHandle = result.VerificationHandle,
                ExpiresAt = result.ExpiresAt!.Value
            });
        }

        private async Task<IEnumerable<IdentityError>> ValidatePasswordAsync(TUser candidate, string password) {
            foreach(var validator in _passwordValidators) {
                var validation = await validator.ValidateAsync(_identityUserManager, candidate, password);
                if(!validation.Succeeded)
                    return validation.Errors;
            }
            return null;
        }

        /// <summary>
        /// Writes the pending account once, after the verification request exists. For a reused account the write carries the
        /// newly submitted password hash, a fresh security stamp and the standard profile fields; for a new account it carries
        /// nothing and only takes part in the concurrency check below.
        /// </summary>
        /// <remarks>
        /// The write is conditional on the account being unchanged since this call read it (Identity's concurrency stamp, which
        /// the EF store enforces). Two registrations for one address that overlap therefore cannot both write: the loser gets
        /// no handle, so a handle is only ever handed to a caller whose password is the one on the account. Returns false when
        /// the account was confirmed or changed in the meantime or the write failed; a confirmed account is never touched.
        /// The write is not cancelable: the request already exists and the account has to match it.
        /// </remarks>
        private async Task<bool> TryBringPendingAccountInLineAsync(TUser account, TUser submitted, string passwordHash) {
            if(account.EmailConfirmed)
                return false;

            var originalUserName = account.UserName;
            if(submitted != null) {
                account.PasswordHash = passwordHash;
                account.SecurityStamp = Guid.NewGuid().ToString();
                account.UserName = submitted.UserName;
                if(!string.Equals(account.PhoneNumber, submitted.PhoneNumber, StringComparison.Ordinal)) {
                    account.PhoneNumber = submitted.PhoneNumber;
                    account.PhoneNumberConfirmed = false;
                }
            }

            var result = await _userManager.UpdateAsync(account);
            // A user name that another account already holds must not cost the registration its password: keep the old name.
            if(result?.Succeeded != true && submitted != null &&
               result?.Errors.Any(error => error.Code is "DuplicateUserName" or "InvalidUserName") == true) {
                account.UserName = originalUserName;
                result = await _userManager.UpdateAsync(account);
            }
            return result?.Succeeded == true;
        }

        private Result<RegistrationVerificationResponse> GenericResponse() =>
            new(new RegistrationVerificationResponse {
                VerificationHandle = VerificationHandle.Create(),
                ExpiresAt = _timeProvider.GetUtcNow().Add(_options.CodeLifetime)
            });

        private static Result<RegistrationVerificationResponse> Failure(string code, string description) =>
            new(ResultCode.BadRequest, Result.CreateErrors(code, description));
    }
}
