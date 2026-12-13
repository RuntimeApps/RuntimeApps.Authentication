using System.ComponentModel.DataAnnotations;

namespace RuntimeApps.Authentication.Features.TwoFactor.Models {
    /// <summary>Request to deliver a login code (email, SMS) for a pending challenge.</summary>
    public class TwoFactorSendModel {
        /// <summary>The challenge handle returned by the login response.</summary>
        [Required]
        public string Challenge { get; set; }

        /// <summary>The delivery-based method name, for example "email".</summary>
        [Required]
        public string Method { get; set; }
    }
}
