using OAuth2AuthenticationAPI.Models;
using OAuth2AuthenticationAPI.Services;
using Microsoft.AspNetCore.Mvc;

namespace OAuth2AuthenticationAPI.Controllers
{
    [ApiController]
    [Route("oauth")]
    public class OAuthController : ControllerBase
    {
        private readonly IOAuthService _oauthService;
        private readonly IUserService _userService;
        private readonly ILogger<OAuthController> _logger;

        public OAuthController(
            IOAuthService oauthService,
            IUserService userService,
            ILogger<OAuthController> logger)
        {
            _oauthService = oauthService;
            _userService = userService;
            _logger = logger;
        }

        /// <summary>
        /// OAuth 2.0 Authorization Endpoint (Step 1 of Authorization Code Flow)
        /// </summary>
        [HttpGet("authorize")]
        public async Task<IActionResult> Authorize([FromQuery] AuthorizeRequest request)
        {
            if (!ModelState.IsValid)
            {
                return BadRequest(new { error = "invalid_request", error_description = "Invalid parameters" });
            }

            // Validate client
            var client = await _oauthService.ValidateClientAsync(request.ClientId);
            if (client == null)
            {
                return BadRequest(new { error = "invalid_client", error_description = "Invalid client_id" });
            }

            // Validate redirect URI
            var allowedUris = client.RedirectUris.Split(',', StringSplitOptions.RemoveEmptyEntries)
                                                  .Select(u => u.Trim());
            if (!allowedUris.Contains(request.RedirectUri))
            {
                return BadRequest(new { error = "invalid_request", error_description = "Invalid redirect_uri" });
            }

            // In a real app, this would show a login/consent page
            // For demo, we'll return info about what would happen
            return Ok(new
            {
                message = "Authorization endpoint - User would see login/consent page here",
                clientName = client.ClientName,
                requestedScope = request.Scope ?? "read",
                redirectUri = request.RedirectUri,
                state = request.State,
                instructions = new
                {
                    step1 = "POST to /oauth/login with username and password",
                    step2 = "Use the authorization code from step 1",
                    step3 = "POST to /oauth/token to exchange code for access token"
                },
                exampleLogin = new
                {
                    method = "POST",
                    url = "/oauth/login",
                    body = new
                    {
                        username = "demo",
                        password = "Demo@123",
                        client_id = request.ClientId,
                        redirect_uri = request.RedirectUri,
                        scope = request.Scope,
                        state = request.State
                    }
                }
            });
        }

        /// <summary>
        /// User Login and Authorization (Simplified for demo)
        /// </summary>
        [HttpPost("login")]
        public async Task<IActionResult> Login([FromBody] dynamic loginData)
        {
            try
            {
                string username = loginData.username;
                string password = loginData.password;
                string clientId = loginData.client_id;
                string redirectUri = loginData.redirect_uri;
                string scope = loginData.scope ?? "read";
                string? state = loginData.state;
                string? codeChallenge = loginData.code_challenge;
                string? codeChallengeMethod = loginData.code_challenge_method;

                // Validate user credentials
                var user = await _userService.ValidateCredentialsAsync(username, password);
                if (user == null)
                {
                    return Unauthorized(new { error = "invalid_grant", error_description = "Invalid credentials" });
                }

                // Validate client
                var client = await _oauthService.ValidateClientAsync(clientId);
                if (client == null)
                {
                    return BadRequest(new { error = "invalid_client" });
                }

                // Generate authorization code
                var authCode = await _oauthService.CreateAuthorizationCodeAsync(
                    client.Id,
                    user.Id,
                    redirectUri,
                    scope,
                    codeChallenge,
                    codeChallengeMethod
                );

                // Build redirect URL with authorization code
                var redirectUrl = $"{redirectUri}?code={authCode.Code}";
                if (!string.IsNullOrEmpty(state))
                {
                    redirectUrl += $"&state={state}";
                }

                return Ok(new
                {
                    message = "Login successful - Authorization code generated",
                    authorizationCode = authCode.Code,
                    redirectUrl = redirectUrl,
                    expiresIn = 600, // 10 minutes
                    nextStep = new
                    {
                        instructions = "Exchange this code for an access token",
                        method = "POST",
                        url = "/oauth/token",
                        body = new
                        {
                            grant_type = "authorization_code",
                            code = authCode.Code,
                            redirect_uri = redirectUri,
                            client_id = clientId,
                            client_secret = "demo_client_secret"
                        }
                    }
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Login error");
                return BadRequest(new { error = "invalid_request" });
            }
        }

        /// <summary>
        /// OAuth 2.0 Token Endpoint (Exchange code for access token)
        /// </summary>
        [HttpPost("token")]
        public async Task<IActionResult> Token([FromForm] TokenRequest request)
        {
            if (!ModelState.IsValid)
            {
                return BadRequest(new { error = "invalid_request" });
            }

            try
            {
                switch (request.GrantType)
                {
                    case "authorization_code":
                        return await HandleAuthorizationCodeGrant(request);

                    case "client_credentials":
                        return await HandleClientCredentialsGrant(request);

                    case "refresh_token":
                        return await HandleRefreshTokenGrant(request);

                    default:
                        return BadRequest(new { error = "unsupported_grant_type" });
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Token generation error");
                return StatusCode(500, new { error = "server_error" });
            }
        }

        /// <summary>
        /// Revoke a token
        /// </summary>
        [HttpPost("revoke")]
        public async Task<IActionResult> Revoke([FromForm] string token)
        {
            if (string.IsNullOrEmpty(token))
            {
                return BadRequest(new { error = "invalid_request" });
            }

            await _oauthService.RevokeTokenAsync(token);

            return Ok(new { message = "Token revoked successfully" });
        }

        private async Task<IActionResult> HandleAuthorizationCodeGrant(TokenRequest request)
        {
            if (string.IsNullOrEmpty(request.Code) || string.IsNullOrEmpty(request.RedirectUri))
            {
                return BadRequest(new { error = "invalid_request" });
            }

            // Validate client
            var client = await _oauthService.ValidateClientAsync(request.ClientId!, request.ClientSecret);
            if (client == null)
            {
                return Unauthorized(new { error = "invalid_client" });
            }

            // Validate authorization code
            var authCode = await _oauthService.ValidateAuthorizationCodeAsync(
                request.Code,
                request.ClientId!,
                request.RedirectUri,
                request.CodeVerifier
            );

            if (authCode == null)
            {
                return BadRequest(new { error = "invalid_grant", error_description = "Invalid authorization code" });
            }

            // Generate tokens
            var tokenResponse = await _oauthService.GenerateTokensAsync(
                authCode.ClientId,
                authCode.UserId,
                authCode.Scope
            );

            return Ok(tokenResponse);
        }

        private async Task<IActionResult> HandleClientCredentialsGrant(TokenRequest request)
        {
            // Validate client
            var client = await _oauthService.ValidateClientAsync(request.ClientId!, request.ClientSecret);
            if (client == null)
            {
                return Unauthorized(new { error = "invalid_client" });
            }

            // Client credentials grant - no user context
            var scope = request.Scope ?? "read";
            var tokenResponse = await _oauthService.GenerateTokensAsync(client.Id, null, scope);

            return Ok(tokenResponse);
        }

        private async Task<IActionResult> HandleRefreshTokenGrant(TokenRequest request)
        {
            if (string.IsNullOrEmpty(request.RefreshToken))
            {
                return BadRequest(new { error = "invalid_request" });
            }

            var tokenResponse = await _oauthService.RefreshAccessTokenAsync(request.RefreshToken);

            if (tokenResponse == null)
            {
                return BadRequest(new { error = "invalid_grant", error_description = "Invalid refresh token" });
            }

            return Ok(tokenResponse);
        }
    }
}