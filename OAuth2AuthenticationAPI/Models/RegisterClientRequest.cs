using System.ComponentModel.DataAnnotations;

namespace OAuth2AuthenticationAPI.Models
{
    public class RegisterClientRequest
    {
        [Required]
        public string ClientName { get; set; } = string.Empty;

        public string Description { get; set; } = string.Empty;

        [Required]
        public string RedirectUris { get; set; } = string.Empty;

        public string AllowedScopes { get; set; } = "read";
    }
}