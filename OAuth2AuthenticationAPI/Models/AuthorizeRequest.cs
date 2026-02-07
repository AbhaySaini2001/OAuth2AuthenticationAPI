using System.ComponentModel.DataAnnotations;

namespace OAuth2AuthenticationAPI.Models
{
    public class AuthorizeRequest
    {
        [Required]
        public string ResponseType { get; set; } = "code";

        [Required]
        public string ClientId { get; set; } = string.Empty;

        [Required]
        public string RedirectUri { get; set; } = string.Empty;

        public string? Scope { get; set; }

        public string? State { get; set; }

        // For PKCE
        public string? CodeChallenge { get; set; }
        public string? CodeChallengeMethod { get; set; } // S256 or plain
    }
}