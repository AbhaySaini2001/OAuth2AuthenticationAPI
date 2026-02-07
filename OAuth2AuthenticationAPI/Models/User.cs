using System.ComponentModel.DataAnnotations;

namespace OAuth2AuthenticationAPI.Models
{
    // User
    public class User
    {
        public int Id { get; set; }

        [Required]
        public string Username { get; set; } = string.Empty;

        [Required]
        public string PasswordHash { get; set; } = string.Empty;

        [EmailAddress]
        public string Email { get; set; } = string.Empty;

        public string FullName { get; set; } = string.Empty;

        public bool IsActive { get; set; } = true;

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

        // External OAuth provider info
        public string? ExternalProvider { get; set; }
        public string? ExternalId { get; set; }
    }
}