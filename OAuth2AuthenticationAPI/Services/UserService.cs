using OAuth2AuthenticationAPI.Data;
using OAuth2AuthenticationAPI.Models;
using Microsoft.EntityFrameworkCore;

namespace OAuth2AuthenticationAPI.Services
{
    public interface IUserService
    {
        Task<User?> ValidateCredentialsAsync(string username, string password);
        Task<User?> GetUserByIdAsync(int userId);
        Task<User?> GetOrCreateExternalUserAsync(string provider, string externalId, string email, string fullName);
    }

    public class UserService : IUserService
    {
        private readonly AppDbContext _context;
        private readonly IPasswordHasher _passwordHasher;
        private readonly ILogger<UserService> _logger;

        public UserService(AppDbContext context, IPasswordHasher passwordHasher, ILogger<UserService> logger)
        {
            _context = context;
            _passwordHasher = passwordHasher;
            _logger = logger;
        }

        public async Task<User?> ValidateCredentialsAsync(string username, string password)
        {
            var user = await _context.Users
                .FirstOrDefaultAsync(u => u.Username == username && u.IsActive);

            if (user == null)
                return null;

            if (!_passwordHasher.VerifyPassword(password, user.PasswordHash))
                return null;

            return user;
        }

        public async Task<User?> GetUserByIdAsync(int userId)
        {
            return await _context.Users.FindAsync(userId);
        }

        public async Task<User?> GetOrCreateExternalUserAsync(string provider, string externalId, string email, string fullName)
        {
            // Try to find existing user
            var user = await _context.Users
                .FirstOrDefaultAsync(u => u.ExternalProvider == provider && u.ExternalId == externalId);

            if (user != null)
                return user;

            // Create new user
            user = new User
            {
                Username = $"{provider}_{externalId}",
                PasswordHash = string.Empty, // External auth, no password
                Email = email,
                FullName = fullName,
                ExternalProvider = provider,
                ExternalId = externalId,
                IsActive = true,
                CreatedAt = DateTime.UtcNow
            };

            _context.Users.Add(user);
            await _context.SaveChangesAsync();

            _logger.LogInformation("New user created from {Provider}: {Email}", provider, email);

            return user;
        }
    }
}