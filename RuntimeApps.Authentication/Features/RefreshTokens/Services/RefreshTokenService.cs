using Microsoft.Extensions.Options;
using RuntimeApps.Authentication.Features.AccountStatus.Contracts;
using RuntimeApps.Authentication.Features.AccountStatus.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Contracts;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Models;
using RuntimeApps.Authentication.Features.AuthenticationEvents.Services;
using RuntimeApps.Authentication.Features.RefreshTokens.Contracts;
using RuntimeApps.Authentication.Features.RefreshTokens.Models;
using RuntimeApps.Authentication.Identity.Contracts;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
namespace RuntimeApps.Authentication.Features.RefreshTokens.Services {
    /// <summary>
    /// Default <see cref="IRefreshTokenService{TKey}"/>. Rotation asks the account status policy before a token
    /// is consumed, so a suspended account can never obtain a new session.
    /// </summary>
    public sealed class RefreshTokenService<TUser, TKey>: IRefreshTokenService<TKey>
        where TUser : class
        where TKey : IEquatable<TKey> {
        private readonly IRefreshTokenStore<TKey> _store;
        private readonly IUserManager<TUser> _userManager;
        private readonly IAccountStatusPolicy<TUser> _accountStatusPolicy;
        private readonly RefreshTokenOptions _options;
        private readonly TimeProvider _timeProvider;
        private readonly IAuthenticationEventPublisher _events;

        public RefreshTokenService(
            IRefreshTokenStore<TKey> store,
            IUserManager<TUser> userManager,
            IAccountStatusPolicy<TUser> accountStatusPolicy,
            IOptions<RefreshTokenOptions> options,
            TimeProvider timeProvider,
            IAuthenticationEventPublisher eventPublisher = null) {
            _events = eventPublisher;
            _store = store ?? throw new ArgumentNullException(nameof(store));
            _userManager = userManager ?? throw new ArgumentNullException(nameof(userManager));
            _accountStatusPolicy = accountStatusPolicy ?? throw new ArgumentNullException(nameof(accountStatusPolicy));
            _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
            _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        }

        public async Task<RefreshTokenSession<TKey>> CreateSessionAsync(
            TKey userId,
            string sessionName = null,
            CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(userId);
            ValidateSessionName(sessionName);

            var now = _timeProvider.GetUtcNow();
            var rawToken = GenerateToken();
            var absoluteExpiresAt = now.Add(_options.AbsoluteSessionLifetime);
            var record = new RefreshToken<TKey> {
                Id = default!,
                UserId = userId,
                FamilyId = Guid.NewGuid(),
                TokenHash = HashToken(rawToken),
                CreatedAt = now,
                ExpiresAt = Earlier(now.Add(_options.TokenLifetime), absoluteExpiresAt),
                AbsoluteExpiresAt = absoluteExpiresAt,
                SessionName = sessionName
            };

            await _store.CreateAsync(record, cancellationToken);
            return ToSession(record, rawToken);
        }

        public async Task<RefreshTokenSession<TKey>> RotateAsync(
            string refreshToken,
            CancellationToken cancellationToken = default) {
            if(string.IsNullOrWhiteSpace(refreshToken))
                return null;

            var tokenHash = HashToken(refreshToken);
            var current = await _store.FindByHashAsync(tokenHash, cancellationToken);
            if(current == null)
                return null;

            var now = _timeProvider.GetUtcNow();
            if(current.RevokedAt.HasValue) {
                // Only a token that was already replaced is a reuse; one revoked by logout is just stale.
                if(current.HasReplacement) {
                    if(_options.RevokeFamilyOnReuse)
                        await _store.RevokeFamilyAsync(current.FamilyId, now, cancellationToken);
                    await ReportReuseAsync(current);
                }
                return null;
            }

            // The absolute limit is checked separately from ExpiresAt so a record whose ExpiresAt was never capped
            // (for example one written by a store that does not persist AbsoluteExpiresAt) is still rejected.
            if(current.ExpiresAt <= now || current.AbsoluteExpiresAt <= now)
                return null;

            // Account status is decided before the token is consumed. A temporary denial (lockout) leaves the
            // token usable once the lockout ends; a permanent one ends every session of the user. The caller
            // sees the same null in every case.
            var user = await _userManager.FindByIdAsync(Convert.ToString(current.UserId, CultureInfo.InvariantCulture));
            var status = user == null
                ? AccountStatusResult.Permanent("The user no longer exists.")
                : await _accountStatusPolicy.EvaluateAsync(user, AccountStatusPurpose.Refresh, cancellationToken);
            if(status.Outcome == AccountStatusOutcome.Temporary) {
                await _events.PublishForAsync(new AccountStatusDenied(AccountStatusPurpose.Refresh, status.Outcome, status.Reason), (object)current.UserId);
                return null;
            }
            if(!status.IsAllowed) {
                // The denial has already been decided, so ending the sessions must not be skipped by an aborted request.
                await _store.RevokeAllAsync(current.UserId, now, CancellationToken.None);
                await _events.PublishForAsync(new AccountStatusDenied(AccountStatusPurpose.Refresh, status.Outcome, status.Reason), (object)current.UserId);
                await _events.PublishForAsync(new SessionsRevoked(SessionRevocationScope.AllSessions, SessionRevocationReasons.AccountDenied), (object)current.UserId);
                return null;
            }

            // The replacement inherits the session's absolute expiry and can never outlive it.
            var rawReplacement = GenerateToken();
            var replacement = new RefreshToken<TKey> {
                Id = default!,
                UserId = current.UserId,
                FamilyId = current.FamilyId,
                TokenHash = HashToken(rawReplacement),
                CreatedAt = now,
                ExpiresAt = Earlier(now.Add(_options.TokenLifetime), current.AbsoluteExpiresAt),
                AbsoluteExpiresAt = current.AbsoluteExpiresAt,
                SessionName = current.SessionName
            };

            var rotated = await _store.TryRotateAsync(
                current.Id, tokenHash, replacement, now, cancellationToken);

            if(!rotated) {
                // Distinguish a concurrent replay from an expiry race. Only a token that another
                // request actually consumed and replaced should trigger family-wide revocation.
                var latest = await _store.FindByHashAsync(tokenHash, cancellationToken);
                if(latest?.RevokedAt.HasValue == true &&
                   latest.HasReplacement &&
                   _options.RevokeFamilyOnReuse) {
                    await _store.RevokeFamilyAsync(latest.FamilyId, now, cancellationToken);
                }
                if(latest?.RevokedAt.HasValue == true && latest.HasReplacement)
                    await ReportReuseAsync(latest);
                return null;
            }

            return ToSession(replacement, rawReplacement);
        }

        public async Task<bool> RevokeAsync(
            string refreshToken,
            CancellationToken cancellationToken = default) {
            if(string.IsNullOrWhiteSpace(refreshToken))
                return false;

            var current = await _store.FindByHashAsync(HashToken(refreshToken), cancellationToken);
            if(current == null)
                return false;

            await _store.RevokeFamilyAsync(current.FamilyId, _timeProvider.GetUtcNow(), cancellationToken);
            return true;
        }

        public async Task<Guid?> RevokeSessionAsync(
            string refreshToken,
            CancellationToken cancellationToken = default) {
            if(string.IsNullOrWhiteSpace(refreshToken))
                return null;

            var current = await _store.FindByHashAsync(HashToken(refreshToken), cancellationToken);
            if(current == null)
                return null;

            await _store.RevokeFamilyAsync(current.FamilyId, _timeProvider.GetUtcNow(), cancellationToken);
            await _events.PublishForAsync(
                new SessionsRevoked(SessionRevocationScope.SingleSession, SessionRevocationReasons.Logout, current.FamilyId), (object)current.UserId);
            return current.FamilyId;
        }

        /// <summary>Publishes the theft signal, and the revocation too when the whole session was ended. Neither holds a token.</summary>
        private async Task ReportReuseAsync(RefreshToken<TKey> reused) {
            await _events.PublishForAsync(
                new RefreshTokenReuseDetected(reused.FamilyId, _options.RevokeFamilyOnReuse), (object)reused.UserId);
            if(_options.RevokeFamilyOnReuse) {
                await _events.PublishForAsync(
                    new SessionsRevoked(SessionRevocationScope.SingleSession, SessionRevocationReasons.RefreshTokenReuse, reused.FamilyId), (object)reused.UserId);
            }
        }

        public Task<int> RevokeAllAsync(TKey userId, CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(userId);
            return _store.RevokeAllAsync(userId, _timeProvider.GetUtcNow(), cancellationToken);
        }

        private RefreshTokenSession<TKey> ToSession(RefreshToken<TKey> token, string rawToken) => new() {
            UserId = token.UserId,
            SessionId = token.FamilyId,
            RefreshToken = rawToken,
            ExpiresAt = token.ExpiresAt
        };

        private static DateTimeOffset Earlier(DateTimeOffset first, DateTimeOffset second) =>
            first <= second ? first : second;

        private static string GenerateToken() {
            var bytes = RandomNumberGenerator.GetBytes(32);
            return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        private static string HashToken(string token) {
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(token));
            return Convert.ToHexString(hash);
        }

        private static void ValidateSessionName(string sessionName) {
            if(sessionName?.Length > 100)
                throw new ArgumentException("Session name cannot exceed 100 characters.", nameof(sessionName));
        }
    }
}
