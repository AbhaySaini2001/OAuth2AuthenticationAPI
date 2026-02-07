namespace OAuth2AuthenticationAPI.Models
{
    public class ClientResponse
    {
        public string ClientId { get; set; } = string.Empty;
        public string ClientSecret { get; set; } = string.Empty;
        public string ClientName { get; set; } = string.Empty;
        public string RedirectUris { get; set; } = string.Empty;
        public string AllowedScopes { get; set; } = string.Empty;
    }
}