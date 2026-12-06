using Microsoft.AspNetCore.Identity;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
namespace RuntimeApps.Authentication.Features.Verification.Services.PurposeHandlers {
    /// <summary>Used for a purpose without a registered handler: the user is saved as it is, which is what the workflow always did for them.</summary>
    internal sealed class FallbackVerificationPurposeHandler<TUser, TKey>(IUserManager<TUser> userManager) : IVerificationPurposeHandler<TUser, TKey>
        where TUser : class where TKey : IEquatable<TKey> {
        public VerificationPurpose Purpose => VerificationPurpose.Custom;

        public async Task<Result<TUser>> CompleteAsync(TUser user, VerificationRequest<TKey> request, CancellationToken cancellationToken) {
            var update = await userManager.UpdateAsync(user);
            return update.Succeeded ? new Result<TUser>(user) : new Result<TUser>(ResultCode.BadRequest, update.Errors);
        }
    }
}
