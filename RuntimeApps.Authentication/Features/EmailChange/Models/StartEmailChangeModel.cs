using RuntimeApps.Authentication.Features.Reauthentication.Models;
using System.ComponentModel.DataAnnotations;

namespace RuntimeApps.Authentication.Features.EmailChange.Models {
    /// <summary>Starts a change of the signed-in account's email address. Re-authentication is always required.</summary>
    public sealed class StartEmailChangeModel: ReauthenticationModel {
        [Required]
        [EmailAddress]
        [MaxLength(256)]
        public string NewEmail { get; set; }
    }
}
