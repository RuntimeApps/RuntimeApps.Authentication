using Microsoft.AspNetCore.Identity;
using RuntimeApps.Authentication.Features.Account.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;

namespace RuntimeApps.Authentication.Endpoints.Common {
    internal static class AuthenticationResponseFactory {
        /// <summary>Copies only the challenge fields. Tokens in <paramref name="meta"/> are never exposed here.</summary>
        internal static AuthenticationContinuationResponse CreateContinuation(Token meta) =>
            string.IsNullOrEmpty(meta?.TwoFactorChallenge)
                ? new AuthenticationContinuationResponse()
                : new AuthenticationContinuationResponse {
                    TwoFactorChallenge = meta.TwoFactorChallenge,
                    ExpiresAt = meta.TwoFactorExpiresAt,
                    Methods = meta.TwoFactorMethods ?? []
                };

        internal static Result<TUserDto, Token> MapResult<TUser, TUserDto, TKey>(Result<TUser, Token> result, IUserMapper<TUser, TUserDto> mapper)
            where TUser : IdentityUser<TKey>
            where TUserDto : class
            where TKey : IEquatable<TKey> {
            return new Result<TUserDto, Token>(result.Code, result.Errors) {
                Data = result.Data != default ? mapper.ToDto(result.Data) : default,
                Meta = result.Meta,
            };
        }
    }
}
