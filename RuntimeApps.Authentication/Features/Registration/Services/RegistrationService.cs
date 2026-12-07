using Microsoft.AspNetCore.Identity;
using RuntimeApps.Authentication.Features.Verification.Services;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.Account.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using RuntimeApps.Authentication.Features.Registration.Contracts;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Features.Registration.Models;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Shared.Models;
namespace RuntimeApps.Authentication.Features.Registration.Services {
    public sealed class RegistrationService<TUser, TKey> : IRegistrationService<TUser, TKey>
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

        public RegistrationService(
            IUserManager<TUser> userManager,
            IUserEmailManager<TUser> emailManager,
            IVerificationWorkflowService<TUser, TKey> verification,
            IUserAccountService<TUser> accountService,
            IEnumerable<IPasswordValidator<TUser>> passwordValidators,
            UserManager<TUser> identityUserManager,
            IOptions<VerificationOptions> options,
            TimeProvider timeProvider = null,
            IAuthenticationEventPublisher eventPublisher = null) {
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

        public async Task<Result<RegistrationVerificationResponse>> RegisterAsync(
            TUser user, string password, CancellationToken cancellationToken = default) {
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
                foreach(var validator in _passwordValidators) {
                    var passwordValidation = await validator.ValidateAsync(_identityUserManager, user, password);
                    if(!passwordValidation.Succeeded)
                        return new Result<RegistrationVerificationResponse>(ResultCode.BadRequest, passwordValidation.Errors);
                }
                cancellationToken.ThrowIfCancellationRequested();
            }

            var existingUser = await _emailManager.FindByEmailAsync(user.Email);
            cancellationToken.ThrowIfCancellationRequested();
            // Do not create or modify confirmed accounts. Keep the response indistinguishable
            // from a pending registration to avoid exposing whether an email is registered.
            if(existingUser?.EmailConfirmed == true)
                return GenericResponse();

            if(existingUser != null) {
                // Reuse the existing pending account without changing any of its data or credentials.
                user = existingUser;
            } else {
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
            var verificationResult = await _verification.StartAsync(
                user, VerificationPurpose.Registration, VerificationChannel.Email, user.Email,
                cancellationToken: cancellationToken);

            if(!verificationResult.Succeeded && verificationResult.ErrorCode == VerificationErrorCodes.RateLimited)
                return GenericResponse();

            if(!verificationResult.Succeeded)
                return Failure(verificationResult.ErrorCode, verificationResult.ErrorDescription);

            return new Result<RegistrationVerificationResponse>(new RegistrationVerificationResponse {
                VerificationHandle = verificationResult.VerificationHandle,
                ExpiresAt = verificationResult.ExpiresAt!.Value
            });
        }

        public async Task<Result<TUser, Token>> VerifyAsync(
            string verificationHandle, string code, CancellationToken cancellationToken = default) {
            var verificationResult = await _verification.VerifyAsync(
                verificationHandle, code, VerificationPurpose.Registration, VerificationChannel.Email, cancellationToken);
            if(!verificationResult.Succeeded)
                return new Result<TUser, Token>(verificationResult.Code, verificationResult.Errors);

            return await _accountService.CompleteRegistrationAsync(verificationResult.Data, cancellationToken);
        }

        public async Task<Result<RegistrationVerificationResponse>> ResendAsync(
            string verificationHandle, CancellationToken cancellationToken = default) {
            var result = await _verification.ResendAsync(
                verificationHandle, VerificationPurpose.Registration, VerificationChannel.Email, cancellationToken);
            if(!result.Succeeded)
                return Failure(result.ErrorCode, result.ErrorDescription);

            return new Result<RegistrationVerificationResponse>(new RegistrationVerificationResponse {
                VerificationHandle = result.VerificationHandle,
                ExpiresAt = result.ExpiresAt!.Value
            });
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
