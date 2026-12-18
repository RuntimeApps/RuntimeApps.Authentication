using RuntimeApps.Authentication.Features.ExternalLogin.Models;
namespace RuntimeApps.Authentication.Features.ExternalLogin.Contracts {
    /// <summary>
    /// Validates a token issued by one external identity provider and returns the identity it proves. Register a custom
    /// provider with <c>AddExternalLoginProvider</c> on the RuntimeApps authentication builder, so that it gets the email
    /// trust policy and <see cref="IExternalLoginService{TUser}"/> like the built-in providers. A provider registered by
    /// hand without them fails startup.
    /// </summary>
    public interface IExternalLoginProvider<TUser> where TUser : class {
        /// <summary>The name clients send as the provider. It is matched without regard to case.</summary>
        string Provider { get; }

        /// <summary>
        /// Validates <paramref name="token"/> with the provider and returns the identity, or <c>null</c> when the token is
        /// invalid. Check the signature, the issuer, the expiry and the audience (your client id), and never log the token.
        /// <para>
        /// <see cref="ExternalLoginProviderResult{TUser}.LoginInfo"/> must carry the provider's stable subject id as its
        /// <c>ProviderKey</c> (for OpenID Connect, the <c>sub</c> claim), and <see cref="Provider"/> as its login provider.
        /// Never use the token, or any other value that changes between logins, as the key: the key is how the account is
        /// found on every later login, so a changing key never matches.
        /// </para>
        /// <para>
        /// Set <see cref="ExternalLoginProviderResult{TUser}.EmailTrustMode"/> on the result. The default, <c>Verified</c>,
        /// trusts Google only, so the email of any other provider is ignored until the provider sets <c>Always</c> (the
        /// provider proves mailbox ownership) or <c>Never</c>.
        /// </para>
        /// </summary>
        Task<ExternalLoginProviderResult<TUser>> ValidateAsync(string token, CancellationToken cancellationToken = default);
    }
}
