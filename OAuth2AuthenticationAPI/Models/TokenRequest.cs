using System.ComponentModel.DataAnnotations;

namespace OAuth2AuthenticationAPI.Models
{
    // DTOs
    public class TokenRequest
    {
        [Required]
        public string GrantType { get; set; } = string.Empty;

        public string? Code { get; set; }

        public string? RedirectUri { get; set; }

        public string? ClientId { get; set; }

        public string? ClientSecret { get; set; }

        public string? RefreshToken { get; set; }

        public string? Scope { get; set; }

        // For PKCE
        public string? CodeVerifier { get; set; }
    }
}