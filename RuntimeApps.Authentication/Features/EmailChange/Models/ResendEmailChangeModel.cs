using System.ComponentModel.DataAnnotations;

namespace RuntimeApps.Authentication.Features.EmailChange.Models {
    public sealed class ResendEmailChangeModel {
        [Required]
        [MaxLength(128)]
        public string VerificationHandle { get; set; }
    }
}
