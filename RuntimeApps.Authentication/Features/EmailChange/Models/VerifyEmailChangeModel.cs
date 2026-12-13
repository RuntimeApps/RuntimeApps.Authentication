using System.ComponentModel.DataAnnotations;

namespace RuntimeApps.Authentication.Features.EmailChange.Models {
    /// <summary>Completes an email change with the code that was sent to the new address.</summary>
    public sealed class VerifyEmailChangeModel {
        [Required]
        [MaxLength(128)]
        public string VerificationHandle { get; set; }

        [Required]
        [MaxLength(64)]
        public string Code { get; set; }
    }
}
