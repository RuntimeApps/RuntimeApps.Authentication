using Microsoft.AspNetCore.Identity;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
namespace RuntimeApps.Authentication.Features.Verification.Services.PurposeHandlers {
    /// <summary>Confirms the account's email address when the registration code is accepted.</summary>
    public sealed class RegistrationVerificationHandler<TUser, TKey>(IUserManager<TUser> userManager, ILookupNormalizer normalizer)
        : IVerificationPurposeHandler<TUser, TKey>
        where TUser : IdentityUser<TKey> where TKey : IEquatable<TKey> {
        public VerificationPurpose Purpose => VerificationPurpose.Registration;

        public bool IsRequestCurrent(TUser user, VerificationRequest<TKey> request) =>
            request.Channel != VerificationChannel.Email || VerificationDestinations.EmailMatches(user, request, normalizer);

        public async Task<Result<TUser>> CompleteAsync(TUser user, VerificationRequest<TKey> request, CancellationToken cancellationToken) {
            if(request.Channel == VerificationChannel.Email) {
                // Checked once more after the request was consumed, in case the address changed in between.
                if(!VerificationDestinations.EmailMatches(user, request, normalizer))
                    return VerificationDestinations.Failure<TUser>(VerificationErrorCodes.DestinationChanged, "The email address associated with this request has changed.");
                user.EmailConfirmed = true;
            }
            var update = await userManager.UpdateAsync(user);
            return update.Succeeded ? new Result<TUser>(user) : new Result<TUser>(ResultCode.BadRequest, update.Errors);
        }
    }
}
