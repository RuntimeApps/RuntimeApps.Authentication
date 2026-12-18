using Microsoft.AspNetCore.Identity;

namespace RuntimeApps.Authentication.Features.ExternalLogin.Models {
    public sealed class ExternalLoginProviderResult<TUser> where TUser : class {
        public TUser User { get; init; }
        /// <summary>
        /// The provider's login. <c>ProviderKey</c> must be the provider's stable subject id, never a token or any value that
        /// changes between logins: it is how the local account is found on every later login.
        /// </summary>
        public UserLoginInfo LoginInfo { get; init; }
        public string Email { get; init; }
        public bool EmailVerified { get; init; }
        public string HostedDomain { get; init; }
        /// <summary>
        /// How the default trust policy should treat <see cref="Email"/>. Set from the provider's options. The default,
        /// <see cref="ExternalLoginEmailTrustMode.Verified"/>, trusts Google only, so a custom provider must set
        /// <see cref="ExternalLoginEmailTrustMode.Always"/> or <see cref="ExternalLoginEmailTrustMode.Never"/>.
        /// </summary>
        public ExternalLoginEmailTrustMode EmailTrustMode { get; init; } = ExternalLoginEmailTrustMode.Verified;
    }
}
