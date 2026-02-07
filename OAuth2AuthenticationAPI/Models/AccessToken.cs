using System.ComponentModel.DataAnnotations;

namespace OAuth2AuthenticationAPI.Models
{
    // Access Token
    public class AccessToken
    {
        public int Id { get; set; }

        [Required]
        public string Token { get; set; } = string.Empty;

        public int? ClientId { get; set; }
        public OAuthClient? Client { get; set; }

        public int? UserId { get; set; }
        public User? User { get; set; }

        public string Scope { get; set; } = string.Empty;

        public DateTime ExpiresAt { get; set; }

        public bool IsRevoked { get; set; } = false;

        public string? RefreshToken { get; set; }

        public DateTime? RefreshTokenExpiresAt { get; set; }

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    }
}