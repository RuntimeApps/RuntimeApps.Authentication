using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.PasswordRecovery.Models;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
namespace RuntimeApps.Authentication.Features.Verification.Services.PurposeHandlers {
    /// <summary>
    /// Password recovery. Only a confirmed email address can recover an account. Link mode delivers an Identity reset
    /// token instead of a code. Completing the request does not change the user: <c>ResetPasswordAsync</c> does that.
    /// </summary>
    public sealed class PasswordResetVerificationHandler<TUser, TKey>: IVerificationPurposeHandler<TUser, TKey>
        where TUser : IdentityUser<TKey> where TKey : IEquatable<TKey> {
        private readonly IUserPasswordManager<TUser> _passwordManager;
        private readonly ILookupNormalizer _normalizer;
        private readonly ForgotPasswordOptions _options;

        public PasswordResetVerificationHandler(IUserPasswordManager<TUser> passwordManager, ILookupNormalizer normalizer, IOptions<ForgotPasswordOptions> options) {
            _passwordManager = passwordManager ?? throw new ArgumentNullException(nameof(passwordManager));
            _normalizer = normalizer ?? throw new ArgumentNullException(nameof(normalizer));
            _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
            _options.Validate();
        }

        public VerificationPurpose Purpose => VerificationPurpose.PasswordReset;

        public bool IsRequestCurrent(TUser user, VerificationRequest<TKey> request) =>
            user.EmailConfirmed &&
            (request.Channel != VerificationChannel.Email || VerificationDestinations.EmailMatches(user, request, _normalizer));

        public Task<string> CreateCredentialAsync(TUser user, VerificationRequest<TKey> request, CancellationToken cancellationToken) =>
            _options.Method == ForgotPasswordMethod.Link
                ? _passwordManager.GeneratePasswordResetTokenAsync(user)
                : Task.FromResult<string>(null);

        public VerificationDelivery GetDelivery(VerificationRequest<TKey> request) =>
            _options.Method == ForgotPasswordMethod.Link
                ? new VerificationDelivery {
                    TokenType = VerificationTokenGeneratorType.Link,
                    IncludeHandle = true,
                    FrontendUrl = _options.FrontendResetUrl
                }
                : new VerificationDelivery { TokenType = VerificationTokenGeneratorType.Code };

        public Task<Result<TUser>> CompleteAsync(TUser user, VerificationRequest<TKey> request, CancellationToken cancellationToken) =>
            Task.FromResult(new Result<TUser>(user));
    }
}
