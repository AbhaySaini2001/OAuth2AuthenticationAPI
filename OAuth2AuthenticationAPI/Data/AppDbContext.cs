using OAuth2AuthenticationAPI.Models;
using Microsoft.EntityFrameworkCore;

namespace OAuth2AuthenticationAPI.Data
{
    public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
    {
        public DbSet<OAuthClient> OAuthClients { get; set; }
        public DbSet<User> Users { get; set; }
        public DbSet<AuthorizationCode> AuthorizationCodes { get; set; }
        public DbSet<AccessToken> AccessTokens { get; set; }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);

            // Configure relationships
            modelBuilder.Entity<AuthorizationCode>()
                .HasOne(ac => ac.Client)
                .WithMany(c => c.AuthorizationCodes)
                .HasForeignKey(ac => ac.ClientId)
                .OnDelete(DeleteBehavior.Cascade);

            modelBuilder.Entity<AccessToken>()
                .HasOne(at => at.Client)
                .WithMany(c => c.AccessTokens)
                .HasForeignKey(at => at.ClientId)
                .OnDelete(DeleteBehavior.Cascade);

            // Indexes
            modelBuilder.Entity<OAuthClient>()
                .HasIndex(c => c.ClientId)
                .IsUnique();

            modelBuilder.Entity<User>()
                .HasIndex(u => u.Username)
                .IsUnique();

            modelBuilder.Entity<AuthorizationCode>()
                .HasIndex(ac => ac.Code)
                .IsUnique();

            // Seed demo data
            modelBuilder.Entity<OAuthClient>().HasData(
                new OAuthClient
                {
                    Id = 1,
                    ClientId = "demo_client_id",
                    ClientSecret = "demo_client_secret",
                    ClientName = "Demo Client Application",
                    Description = "Demo OAuth 2.0 client for testing",
                    RedirectUris = "http://localhost:3000/callback,https://oauth.pstmn.io/v1/callback",
                    AllowedGrantTypes = "authorization_code,client_credentials,refresh_token",
                    AllowedScopes = "read,write,profile",
                    IsActive = true,
                    CreatedAt = DateTime.UtcNow
                }
            );

            modelBuilder.Entity<User>().HasData(
                new User
                {
                    Id = 1,
                    Username = "demo",
                    PasswordHash = "demo_hash", // Will be replaced with actual hash
                    Email = "demo@example.com",
                    FullName = "Demo User",
                    IsActive = true,
                    CreatedAt = DateTime.UtcNow
                }
            );
        }
    }
}