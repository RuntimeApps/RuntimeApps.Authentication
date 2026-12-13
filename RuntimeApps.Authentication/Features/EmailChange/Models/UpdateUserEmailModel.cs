using System.ComponentModel.DataAnnotations;

namespace RuntimeApps.Authentication.Features.EmailChange.Models {
    /// <summary>An administrator's request to set another account's email address.</summary>
    public sealed class UpdateUserEmailModel {
        [Required]
        [EmailAddress]
        [MaxLength(256)]
        public string NewEmail { get; set; }
    }
}
