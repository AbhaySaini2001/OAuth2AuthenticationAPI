using System.ComponentModel.DataAnnotations;

namespace OAuth2AuthenticationAPI.Models
{
    // Authorization Code (temporary code for Authorization Code Flow)
    public class AuthorizationCode
    {
        public int Id { get; set; }

        [Required]
        public string Code { get; set; } = string.Empty;

        public int ClientId { get; set; }
        public OAuthClient Client { get; set; } = null!;

        public int UserId { get; set; }
        public User User { get; set; } = null!;

        public string RedirectUri { get; set; } = string.Empty;

        public string Scope { get; set; } = string.Empty;

        public DateTime ExpiresAt { get; set; }

        public bool IsUsed { get; set; } = false;

        public string? CodeChallenge { get; set; } // For PKCE
        public string? CodeChallengeMethod { get; set; } // For PKCE

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    }
}