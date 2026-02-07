using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace OAuth2AuthenticationAPI.Controllers
{
    [ApiController]
    [Route("api")]
    public class ApiController : ControllerBase
    {
        /// <summary>
        /// Public endpoint - No authentication required
        /// </summary>
        [HttpGet("public")]
        public IActionResult GetPublicData()
        {
            return Ok(new
            {
                message = "This is public data - no OAuth required",
                timestamp = DateTime.UtcNow,
                data = new[] { "item1", "item2", "item3" }
            });
        }

        /// <summary>
        /// Protected endpoint - Requires valid OAuth access token
        /// </summary>
        [Authorize]
        [HttpGet("protected")]
        public IActionResult GetProtectedData()
        {
            var scope = User.FindFirst("scope")?.Value;
            var clientId = User.FindFirst("client_id")?.Value;
            var userId = User.FindFirst("sub")?.Value;

            return Ok(new
            {
                message = "This is protected data - OAuth token required",
                accessGranted = true,
                scope = scope,
                clientId = clientId,
                userId = userId,
                timestamp = DateTime.UtcNow,
                data = new[]
                {
                    new { id = 1, name = "Protected Item 1", value = 100 },
                    new { id = 2, name = "Protected Item 2", value = 200 },
                    new { id = 3, name = "Protected Item 3", value = 300 }
                }
            });
        }

        /// <summary>
        /// User profile endpoint - Requires 'profile' scope
        /// </summary>
        [Authorize]
        [HttpGet("profile")]
        public IActionResult GetProfile()
        {
            var scope = User.FindFirst("scope")?.Value;
            var scopes = scope?.Split(',', StringSplitOptions.RemoveEmptyEntries) ?? Array.Empty<string>();

            if (!scopes.Contains("profile"))
            {
                return Forbid();
            }

            var userId = User.FindFirst("sub")?.Value;

            return Ok(new
            {
                userId = userId,
                username = "demo",
                email = "demo@example.com",
                fullName = "Demo User",
                profilePicture = "https://via.placeholder.com/150",
                createdAt = DateTime.UtcNow.AddMonths(-6),
                scope = scope
            });
        }

        /// <summary>
        /// Write operation - Requires 'write' scope
        /// </summary>
        [Authorize]
        [HttpPost("data")]
        public IActionResult CreateData([FromBody] dynamic data)
        {
            var scope = User.FindFirst("scope")?.Value;
            var scopes = scope?.Split(',', StringSplitOptions.RemoveEmptyEntries) ?? Array.Empty<string>();

            if (!scopes.Contains("write"))
            {
                return StatusCode(403, new { error = "insufficient_scope", error_description = "This endpoint requires 'write' scope" });
            }

            return Ok(new
            {
                message = "Data created successfully",
                createdBy = User.FindFirst("client_id")?.Value,
                data = new
                {
                    id = new Random().Next(100, 999),
                    content = data.ToString(),
                    createdAt = DateTime.UtcNow
                }
            });
        }

        /// <summary>
        /// Get current token info
        /// </summary>
        [Authorize]
        [HttpGet("tokeninfo")]
        public IActionResult GetTokenInfo()
        {
            return Ok(new
            {
                claims = User.Claims.Select(c => new { c.Type, c.Value }).ToList(),
                scope = User.FindFirst("scope")?.Value,
                clientId = User.FindFirst("client_id")?.Value,
                userId = User.FindFirst("sub")?.Value,
                tokenExpiry = User.FindFirst("exp")?.Value
            });
        }
    }
}