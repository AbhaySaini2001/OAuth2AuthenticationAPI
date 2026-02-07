using OAuth2AuthenticationAPI.Data;
using OAuth2AuthenticationAPI.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;

namespace OAuth2AuthenticationAPI.Services
{
    public interface IOAuthService
    {
        Task<OAuthClient?> ValidateClientAsync(string clientId, string? clientSecret = null);
        Task<AuthorizationCode> CreateAuthorizationCodeAsync(int clientId, int userId, string redirectUri, string scope, string? codeChallenge = null, string? codeChallengeMethod = null);
        Task<AuthorizationCode?> ValidateAuthorizationCodeAsync(string code, string clientId, string redirectUri, string? codeVerifier = null);
        Task<TokenResponse> GenerateTokensAsync(int? clientId, int? userId, string scope);
        Task<TokenResponse?> RefreshAccessTokenAsync(string refreshToken);
        Task<bool> RevokeTokenAsync(string token);
        string GenerateAuthorizationCode();
    }

    public class OAuthService : IOAuthService
    {
        private readonly AppDbContext _context;
        private readonly IConfiguration _configuration;
        private readonly ILogger<OAuthService> _logger;

        public OAuthService(AppDbContext context, IConfiguration configuration, ILogger<OAuthService> logger)
        {
            _context = context;
            _configuration = configuration;
            _logger = logger;
        }

        public async Task<OAuthClient?> ValidateClientAsync(string clientId, string? clientSecret = null)
        {
            var client = await _context.OAuthClients
                .FirstOrDefaultAsync(c => c.ClientId == clientId && c.IsActive);

            if (client == null)
                return null;

            // For client credentials grant, verify secret
            if (clientSecret != null && client.ClientSecret != clientSecret)
                return null;

            return client;
        }

        public async Task<AuthorizationCode> CreateAuthorizationCodeAsync(
            int clientId,
            int userId,
            string redirectUri,
            string scope,
            string? codeChallenge = null,
            string? codeChallengeMethod = null)
        {
            var code = GenerateAuthorizationCode();

            var authCode = new AuthorizationCode
            {
                Code = code,
                ClientId = clientId,
                UserId = userId,
                RedirectUri = redirectUri,
                Scope = scope,
                CodeChallenge = codeChallenge,
                CodeChallengeMethod = codeChallengeMethod,
                ExpiresAt = DateTime.UtcNow.AddMinutes(10), // Authorization codes expire quickly
                CreatedAt = DateTime.UtcNow
            };

            _context.AuthorizationCodes.Add(authCode);
            await _context.SaveChangesAsync();

            _logger.LogInformation("Authorization code created for client: {ClientId}, user: {UserId}", clientId, userId);

            return authCode;
        }

        public async Task<AuthorizationCode?> ValidateAuthorizationCodeAsync(
            string code,
            string clientId,
            string redirectUri,
            string? codeVerifier = null)
        {
            var authCode = await _context.AuthorizationCodes
                .Include(ac => ac.Client)
                .Include(ac => ac.User)
                .FirstOrDefaultAsync(ac => ac.Code == code && !ac.IsUsed);

            if (authCode == null)
            {
                _logger.LogWarning("Invalid or already used authorization code");
                return null;
            }

            // Verify client
            if (authCode.Client.ClientId != clientId)
            {
                _logger.LogWarning("Client ID mismatch for authorization code");
                return null;
            }

            // Verify redirect URI
            if (authCode.RedirectUri != redirectUri)
            {
                _logger.LogWarning("Redirect URI mismatch for authorization code");
                return null;
            }

            // Check expiration
            if (authCode.ExpiresAt < DateTime.UtcNow)
            {
                _logger.LogWarning("Expired authorization code");
                return null;
            }

            // Verify PKCE if used
            if (!string.IsNullOrEmpty(authCode.CodeChallenge))
            {
                if (string.IsNullOrEmpty(codeVerifier))
                {
                    _logger.LogWarning("Code verifier required but not provided");
                    return null;
                }

                if (!VerifyPKCE(codeVerifier, authCode.CodeChallenge, authCode.CodeChallengeMethod))
                {
                    _logger.LogWarning("PKCE verification failed");
                    return null;
                }
            }

            // Mark as used
            authCode.IsUsed = true;
            await _context.SaveChangesAsync();

            return authCode;
        }

        public async Task<TokenResponse> GenerateTokensAsync(int? clientId, int? userId, string scope)
        {
            var accessToken = GenerateJwtToken(clientId, userId, scope);
            var refreshToken = GenerateRefreshToken();

            var tokenEntity = new AccessToken
            {
                Token = accessToken,
                ClientId = clientId,
                UserId = userId,
                Scope = scope,
                ExpiresAt = DateTime.UtcNow.AddHours(1),
                RefreshToken = refreshToken,
                RefreshTokenExpiresAt = DateTime.UtcNow.AddDays(30),
                CreatedAt = DateTime.UtcNow
            };

            _context.AccessTokens.Add(tokenEntity);
            await _context.SaveChangesAsync();

            _logger.LogInformation("Access token generated for client: {ClientId}, user: {UserId}", clientId, userId);

            return new TokenResponse
            {
                AccessToken = accessToken,
                TokenType = "Bearer",
                ExpiresIn = 3600, // 1 hour in seconds
                RefreshToken = refreshToken,
                Scope = scope
            };
        }

        public async Task<TokenResponse?> RefreshAccessTokenAsync(string refreshToken)
        {
            var tokenEntity = await _context.AccessTokens
                .Include(t => t.Client)
                .Include(t => t.User)
                .FirstOrDefaultAsync(t => t.RefreshToken == refreshToken && !t.IsRevoked);

            if (tokenEntity == null)
            {
                _logger.LogWarning("Invalid or revoked refresh token");
                return null;
            }

            if (tokenEntity.RefreshTokenExpiresAt < DateTime.UtcNow)
            {
                _logger.LogWarning("Expired refresh token");
                return null;
            }

            // Revoke old token
            tokenEntity.IsRevoked = true;
            await _context.SaveChangesAsync();

            // Generate new tokens
            return await GenerateTokensAsync(tokenEntity.ClientId, tokenEntity.UserId, tokenEntity.Scope);
        }

        public async Task<bool> RevokeTokenAsync(string token)
        {
            var tokenEntity = await _context.AccessTokens
                .FirstOrDefaultAsync(t => t.Token == token || t.RefreshToken == token);

            if (tokenEntity == null)
                return false;

            tokenEntity.IsRevoked = true;
            await _context.SaveChangesAsync();

            _logger.LogInformation("Token revoked");
            return true;
        }

        public string GenerateAuthorizationCode()
        {
            var randomBytes = new byte[32];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(randomBytes);
            }
            return Convert.ToBase64String(randomBytes).Replace("+", "-").Replace("/", "_").Replace("=", "");
        }

        private string GenerateJwtToken(int? clientId, int? userId, string scope)
        {
            var secretKey = _configuration["JwtSettings:SecretKey"];
            var issuer = _configuration["JwtSettings:Issuer"];
            var audience = _configuration["JwtSettings:Audience"];

            var securityKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(secretKey!));
            var credentials = new SigningCredentials(securityKey, SecurityAlgorithms.HmacSha256);

            var claims = new List<Claim>
            {
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
                new Claim("scope", scope)
            };

            if (clientId.HasValue)
                claims.Add(new Claim("client_id", clientId.Value.ToString()));

            if (userId.HasValue)
                claims.Add(new Claim(JwtRegisteredClaimNames.Sub, userId.Value.ToString()));

            var token = new JwtSecurityToken(
                issuer: issuer,
                audience: audience,
                claims: claims,
                expires: DateTime.UtcNow.AddHours(1),
                signingCredentials: credentials
            );

            return new JwtSecurityTokenHandler().WriteToken(token);
        }

        private string GenerateRefreshToken()
        {
            var randomBytes = new byte[64];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(randomBytes);
            }
            return Convert.ToBase64String(randomBytes);
        }

        private bool VerifyPKCE(string codeVerifier, string codeChallenge, string? method)
        {
            if (method == "S256")
            {
                using var sha256 = SHA256.Create();
                var hash = sha256.ComputeHash(Encoding.UTF8.GetBytes(codeVerifier));
                var computed = Convert.ToBase64String(hash).Replace("+", "-").Replace("/", "_").Replace("=", "");
                return computed == codeChallenge;
            }
            else // plain
            {
                return codeVerifier == codeChallenge;
            }
        }
    }
}