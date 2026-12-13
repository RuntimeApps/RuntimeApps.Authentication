using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.IdentityModel.Tokens;
using RuntimeApps.Authentication.Identity.Contracts;
using RuntimeApps.Authentication.Shared.Models;
using System.IdentityModel.Tokens.Jwt;
namespace RuntimeApps.Authentication.Features.Account.Services {
    /// <summary>
    /// Issues access JWTs signed with <c>TokenValidationParameters.IssuerSigningKey</c>. The algorithm follows the key type
    /// (or the first matching entry of <c>ValidAlgorithms</c>), the key's <c>KeyId</c> is written as the <c>kid</c> header,
    /// and the token lives for <c>RefreshInterval</c>. The Identity security stamp is never copied into a token: it is key
    /// material for Identity's email and phone codes, and a JWT payload can be read by whoever holds the token.
    /// When a session version claim type is supplied, a one-way hash of the stamp is written under that claim instead, so
    /// the API can tell that the stamp changed without learning it.
    /// </summary>
    public class JwtProvider<TUser, TKey>: IJwtProvider<TUser>
        where TUser : IdentityUser<TKey>
        where TKey : IEquatable<TKey> {
        private const string DefaultSecurityStampClaimType = "AspNet.Identity.SecurityStamp";

        private readonly JwtBearerOptions _jwtOption;
        private readonly IUserClaimsPrincipalFactory<TUser> _userClaimsPrincipalFactory;
        private readonly string _securityStampClaimType;
        private readonly string _sessionVersionClaimType;
        private readonly string _sessionVersionDomain;

        /// <param name="options">The options of the JWT scheme, for example <c>IOptionsMonitor&lt;JwtBearerOptions&gt;.Get(scheme)</c>.</param>
        /// <param name="userClaimsPrincipalFactory">Creates the claims that go into the token.</param>
        /// <param name="identityOptions">Supplies the security stamp claim type to keep out of tokens; Identity's default is used when null.</param>
        public JwtProvider(JwtBearerOptions options, IUserClaimsPrincipalFactory<TUser> userClaimsPrincipalFactory, IdentityOptions identityOptions = null) {
            _jwtOption = options ?? throw new ArgumentNullException(nameof(options));
            _userClaimsPrincipalFactory = userClaimsPrincipalFactory ?? throw new ArgumentNullException(nameof(userClaimsPrincipalFactory));
            _securityStampClaimType = identityOptions?.ClaimsIdentity?.SecurityStampClaimType ?? DefaultSecurityStampClaimType;
        }
        /// <param name="sessionVersionClaimType">When set, the token carries a hash of the user's security stamp under this claim.
        /// Issuing then fails if the principal factory supplies no security stamp, because the token could never be validated.</param>
        /// <param name="sessionVersionDomain">Must equal <c>JwtSessionValidationOptions.Domain</c>, or the API rejects the token. Null means the default.</param>
        public JwtProvider(JwtBearerOptions options,
                           IUserClaimsPrincipalFactory<TUser> userClaimsPrincipalFactory,
                           IdentityOptions identityOptions,
                           string sessionVersionClaimType,
                           string sessionVersionDomain = null)
            : this(options, userClaimsPrincipalFactory, identityOptions) {
            _sessionVersionClaimType = string.IsNullOrWhiteSpace(sessionVersionClaimType) ? null : sessionVersionClaimType;
            _sessionVersionDomain = sessionVersionDomain;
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
            var claims = principal.Claims.Where(claim => !string.Equals(claim.Type, _securityStampClaimType, StringComparison.Ordinal)).ToList();
            if(_sessionVersionClaimType != null) {
                var stamp = principal.FindFirst(_securityStampClaimType)?.Value
                    ?? throw new InvalidOperationException("Session validation is enabled, but the user store supplied no security stamp, so the token could never be validated. Use a store that supports security stamps or disable JwtSessionValidationOptions.Enabled.");
                // A claim of that name from the principal factory must not be able to stand in for the real one.
                claims.RemoveAll(claim => string.Equals(claim.Type, _sessionVersionClaimType, StringComparison.Ordinal));
                claims.Add(new System.Security.Claims.Claim(_sessionVersionClaimType, JwtSessionVersion.Compute(stamp, _sessionVersionDomain)));
            }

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
