using Microsoft.AspNetCore.Identity;
using RuntimeApps.Authentication.Features.Verification.Contracts;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
namespace RuntimeApps.Authentication.Features.Verification.Services.PurposeHandlers {
    /// <summary>
    /// Changes the account's email to the request's destination once the code sent to that address is accepted. The
    /// address is never touched before that. Identity's change-email operation sets the address, confirms it and rotates the
    /// security stamp. When the user name is the old email address it follows the change. Ending the user's sessions is
    /// left to the caller.
    /// </summary>
    /// <remarks>
    /// Needs an Identity token provider registered under <c>IdentityOptions.Tokens.ChangeEmailTokenProvider</c>
    /// (the Default provider unless changed), because the library asks Identity for a change-email token and redeems it
    /// straight away.
    /// </remarks>
    public sealed class EmailChangeVerificationHandler<TUser, TKey>(IUserEmailManager<TUser> emailManager, ILookupNormalizer normalizer)
        : IVerificationPurposeHandler<TUser, TKey>
        where TUser : IdentityUser<TKey> where TKey : IEquatable<TKey> {
        public VerificationPurpose Purpose => VerificationPurpose.EmailChange;

        /// <summary>One change at a time: a new request, or a completed one, ends the user's other pending changes.</summary>
        public bool SupersedesOtherPendingRequests => true;

        /// <summary>An email change is only possible by email, and only while the account does not already have the new address.</summary>
        public bool IsRequestCurrent(TUser user, VerificationRequest<TKey> request) =>
            request.Channel == VerificationChannel.Email &&
            !VerificationDestinations.EmailMatches(user, request, normalizer);

        public Task<Result<TUser>> CompleteAsync(TUser user, VerificationRequest<TKey> request, CancellationToken cancellationToken) =>
            ApplyAsync(emailManager, normalizer, user, request.Destination);

        /// <summary>
        /// Changes the address through Identity (set, confirmed, security stamp rotated). Shared by the verified change
        /// and the administrator's direct change, so both follow the same duplicate and user-name rules.
        /// </summary>
        internal static async Task<Result<TUser>> ApplyAsync(IUserEmailManager<TUser> emailManager,
                                                             ILookupNormalizer normalizer,
                                                             TUser user,
                                                             string newEmail) {
            // Identity only rejects a duplicate when RequireUniqueEmail is on, so the check is made here. Another account
            // holding the address is reported like any unusable request, so the caller learns nothing about that account.
            var holder = await emailManager.FindByEmailAsync(newEmail);
            if(holder != null && !EqualityComparer<TKey>.Default.Equals(holder.Id, user.Id))
                return Unavailable();

            var oldEmail = user.Email;
            var oldConfirmed = user.EmailConfirmed;
            var oldUserName = user.UserName;
            if(!string.IsNullOrEmpty(oldUserName) && !string.IsNullOrEmpty(oldEmail) &&
               string.Equals(normalizer.NormalizeName(oldUserName), normalizer.NormalizeName(oldEmail), StringComparison.Ordinal))
                user.UserName = newEmail;

            var token = await emailManager.GenerateChangeEmailTokenAsync(user, newEmail);
            var change = await emailManager.ChangeEmailAsync(user, newEmail, token);
            if(change.Succeeded)
                return new Result<TUser>(user);

            // The user object is shared with the rest of the request, so put back what Identity changed in memory;
            // otherwise a later save would persist an address that failed to change.
            user.Email = oldEmail;
            user.EmailConfirmed = oldConfirmed;
            user.UserName = oldUserName;
            if(change.Errors.Any(error => error.Code is "DuplicateEmail" or "DuplicateUserName"))
                return Unavailable();
            return new Result<TUser>(ResultCode.BadRequest, change.Errors);
        }

        private static Result<TUser> Unavailable() =>
            VerificationDestinations.Failure<TUser>(VerificationErrorCodes.Unavailable, "The verification request is unavailable.");
    }
}
