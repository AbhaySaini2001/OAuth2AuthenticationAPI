using OAuth2AuthenticationAPI.Data;
using OAuth2AuthenticationAPI.Models;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Security.Cryptography;

namespace OAuth2AuthenticationAPI.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class ClientController : ControllerBase
    {
        private readonly AppDbContext _context;
        private readonly ILogger<ClientController> _logger;

        public ClientController(AppDbContext context, ILogger<ClientController> logger)
        {
            _context = context;
            _logger = logger;
        }

        /// <summary>
        /// Register a new OAuth client
        /// </summary>
        [HttpPost("register")]
        public async Task<IActionResult> RegisterClient([FromBody] RegisterClientRequest request)
        {
            if (!ModelState.IsValid)
            {
                return BadRequest(ModelState);
            }

            try
            {
                var clientId = GenerateClientId();
                var clientSecret = GenerateClientSecret();

                var client = new OAuthClient
                {
                    ClientId = clientId,
                    ClientSecret = clientSecret,
                    ClientName = request.ClientName,
                    Description = request.Description,
                    RedirectUris = request.RedirectUris,
                    AllowedGrantTypes = "authorization_code,client_credentials,refresh_token",
                    AllowedScopes = request.AllowedScopes,
                    IsActive = true,
                    CreatedAt = DateTime.UtcNow
                };

                _context.OAuthClients.Add(client);
                await _context.SaveChangesAsync();

                _logger.LogInformation("New OAuth client registered: {ClientName}", request.ClientName);

                return Ok(new
                {
                    message = "OAuth client registered successfully. Save these credentials securely!",
                    client = new ClientResponse
                    {
                        ClientId = clientId,
                        ClientSecret = clientSecret,
                        ClientName = request.ClientName,
                        RedirectUris = request.RedirectUris,
                        AllowedScopes = request.AllowedScopes
                    },
                    warning = "The client_secret will not be shown again. Store it securely!"
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error registering OAuth client");
                return StatusCode(500, new { error = "Failed to register client" });
            }
        }

        /// <summary>
        /// List all registered clients (secrets are hidden)
        /// </summary>
        [HttpGet("list")]
        public async Task<IActionResult> ListClients()
        {
            var clients = await _context.OAuthClients
                .Select(c => new
                {
                    c.Id,
                    c.ClientId,
                    ClientSecretPreview = c.ClientSecret.Substring(0, 10) + "...",
                    c.ClientName,
                    c.Description,
                    c.RedirectUris,
                    c.AllowedScopes,
                    c.IsActive,
                    c.CreatedAt
                })
                .ToListAsync();

            return Ok(new { count = clients.Count, clients });
        }

        /// <summary>
        /// Get client details
        /// </summary>
        [HttpGet("{clientId}")]
        public async Task<IActionResult> GetClient(string clientId)
        {
            var client = await _context.OAuthClients
                .FirstOrDefaultAsync(c => c.ClientId == clientId);

            if (client == null)
            {
                return NotFound(new { error = "Client not found" });
            }

            return Ok(new
            {
                client.ClientId,
                ClientSecretPreview = client.ClientSecret.Substring(0, 10) + "...",
                client.ClientName,
                client.Description,
                client.RedirectUris,
                client.AllowedGrantTypes,
                client.AllowedScopes,
                client.IsActive,
                client.CreatedAt
            });
        }

        /// <summary>
        /// Revoke a client (deactivate)
        /// </summary>
        [HttpPost("{clientId}/revoke")]
        public async Task<IActionResult> RevokeClient(string clientId)
        {
            var client = await _context.OAuthClients
                .FirstOrDefaultAsync(c => c.ClientId == clientId);

            if (client == null)
            {
                return NotFound(new { error = "Client not found" });
            }

            client.IsActive = false;
            await _context.SaveChangesAsync();

            _logger.LogInformation("OAuth client revoked: {ClientId}", clientId);

            return Ok(new { message = "Client revoked successfully" });
        }

        private string GenerateClientId()
        {
            return $"client_{Guid.NewGuid():N}";
        }

        private string GenerateClientSecret()
        {
            var randomBytes = new byte[32];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(randomBytes);
            }
            return Convert.ToBase64String(randomBytes).Replace("+", "-").Replace("/", "_").Replace("=", "");
        }
    }
}