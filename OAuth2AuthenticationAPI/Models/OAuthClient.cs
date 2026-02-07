using System.ComponentModel.DataAnnotations;

namespace OAuth2AuthenticationAPI.Models
{
    // OAuth Client (Application that wants to access the API)
    public class OAuthClient
    {
        public int Id { get; set; }

        [Required]
        public string ClientId { get; set; } = string.Empty;

        [Required]
        public string ClientSecret { get; set; } = string.Empty;

        [Required]
        public string ClientName { get; set; } = string.Empty;

        public string Description { get; set; } = string.Empty;

        // Redirect URIs (comma-separated)
        public string RedirectUris { get; set; } = string.Empty;

        // Allowed grant types
        public string AllowedGrantTypes { get; set; } = "authorization_code,client_credentials";

        // Allowed scopes
        public string AllowedScopes { get; set; } = "read,write";

        public bool IsActive { get; set; } = true;

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

        // Navigation properties
        public ICollection<AuthorizationCode> AuthorizationCodes { get; set; } = new List<AuthorizationCode>();
        public ICollection<AccessToken> AccessTokens { get; set; } = new List<AccessToken>();
    }
}