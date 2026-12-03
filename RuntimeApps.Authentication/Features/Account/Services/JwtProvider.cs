using System.IdentityModel.Tokens.Jwt;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
namespace RuntimeApps.Authentication.Features.Account.Services {
    /// <summary>
    /// Issues access JWTs signed with <c>TokenValidationParameters.IssuerSigningKey</c>. The algorithm follows the key type
    /// (or the first matching entry of <c>ValidAlgorithms</c>), the key's <c>KeyId</c> is written as the <c>kid</c> header,
    /// and the token lives for <c>RefreshInterval</c>. The Identity security stamp is never copied into a token: it is key
    /// material for Identity's email and phone codes, and a JWT payload can be read by whoever holds the token.
    /// </summary>
    public class JwtProvider<TUser, TKey>: IJwtProvider<TUser>
        where TUser : IdentityUser<TKey>
        where TKey : IEquatable<TKey> {
        private const string DefaultSecurityStampClaimType = "AspNet.Identity.SecurityStamp";

        private readonly JwtBearerOptions _jwtOption;
        private readonly IUserClaimsPrincipalFactory<TUser> _userClaimsPrincipalFactory;
        private readonly string _securityStampClaimType;

        public JwtProvider(IOptions<JwtBearerOptions> options, IUserClaimsPrincipalFactory<TUser> userClaimsPrincipalFactory)
            : this(options?.Value, userClaimsPrincipalFactory, null) {
        }
        public JwtProvider(JwtBearerOptions options, IUserClaimsPrincipalFactory<TUser> userClaimsPrincipalFactory)
            : this(options, userClaimsPrincipalFactory, null) {
        }
        /// <param name="identityOptions">Supplies the security stamp claim type to keep out of tokens; Identity's default is used when null.</param>
        public JwtProvider(JwtBearerOptions options, IUserClaimsPrincipalFactory<TUser> userClaimsPrincipalFactory, IdentityOptions identityOptions) {
            _jwtOption = options ?? throw new ArgumentNullException(nameof(options));
            _userClaimsPrincipalFactory = userClaimsPrincipalFactory ?? throw new ArgumentNullException(nameof(userClaimsPrincipalFactory));
            _securityStampClaimType = identityOptions?.ClaimsIdentity?.SecurityStampClaimType ?? DefaultSecurityStampClaimType;
        }
        public async Task<Token> GenerateTokenAsync(TUser user, CancellationToken cancellationToken = default) {
            cancellationToken.ThrowIfCancellationRequested();
            var parameters = _jwtOption.TokenValidationParameters;
            var key = parameters?.IssuerSigningKey
                ?? throw new InvalidOperationException("JWT signing is not configured. Set TokenValidationParameters.IssuerSigningKey.");
            var algorithm = JwtSigningAlgorithms.SelectSigningAlgorithm(parameters)
                ?? throw new InvalidOperationException($"The signing key type {key.GetType().Name} is not supported. Use a symmetric, RSA or ECDSA key.");
            var credential = new SigningCredentials(key, algorithm);

            var principal = await _userClaimsPrincipalFactory.CreateAsync(user);
            cancellationToken.ThrowIfCancellationRequested();
            var claims = principal.Claims.Where(claim => !string.Equals(claim.Type, _securityStampClaimType, StringComparison.Ordinal));

            DateTime expire = DateTime.UtcNow.Add(_jwtOption.RefreshInterval);
            var token = new JwtSecurityToken(parameters.ValidIssuer, parameters.ValidAudience,
                claims,
                expires: expire,
                signingCredentials: credential
                );
            var tokenString = new JwtSecurityTokenHandler().WriteToken(token);

            return new Token() {
                AuthenticationToken = tokenString,
                ExpireDate = expire
            };
        }
    }
}
