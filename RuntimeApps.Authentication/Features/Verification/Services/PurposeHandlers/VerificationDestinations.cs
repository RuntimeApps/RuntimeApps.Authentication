using Microsoft.AspNetCore.Identity;
using RuntimeApps.Authentication.Features.Verification.Models;
using RuntimeApps.Authentication.Shared.Models;
namespace RuntimeApps.Authentication.Features.Verification.Services.PurposeHandlers {
    internal static class VerificationDestinations {
        /// <summary>True when the account's current email is the destination the request was created for.</summary>
        public static bool EmailMatches<TUser, TKey>(TUser user, VerificationRequest<TKey> request, ILookupNormalizer normalizer)
            where TUser : IdentityUser<TKey> where TKey : IEquatable<TKey> =>
            string.Equals(normalizer.NormalizeEmail(user.Email ?? string.Empty), request.NormalizedDestination, StringComparison.Ordinal);

        public static Result<TUser> Failure<TUser>(string code, string description) =>
            new(ResultCode.BadRequest, Result.CreateErrors(code, description));
    }
}
