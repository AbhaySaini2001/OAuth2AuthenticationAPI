using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi;
using OAuth2AuthenticationAPI.Data;
using OAuth2AuthenticationAPI.Services;
using System.Text;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();

// Configure Swagger with OAuth 2.0 support
builder.Services.AddSwaggerGen(options =>
{
    options.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "OAuth 2.0 Authentication API",
        Version = "v1",
        Description = "Complete OAuth 2.0 implementation with Authorization Code, Client Credentials, and Refresh Token flows"
    });

    // Add OAuth 2.0 security definition
    options.AddSecurityDefinition("oauth2", new OpenApiSecurityScheme
    {
        Type = SecuritySchemeType.OAuth2,
        Flows = new OpenApiOAuthFlows
        {
            AuthorizationCode = new OpenApiOAuthFlow
            {
                AuthorizationUrl = new Uri("/oauth/authorize", UriKind.Relative),
                TokenUrl = new Uri("/oauth/token", UriKind.Relative),
                Scopes = new Dictionary<string, string>
                {
                    { "read", "Read access" },
                    { "write", "Write access" },
                    { "profile", "Access user profile" }
                }
            },
            ClientCredentials = new OpenApiOAuthFlow
            {
                TokenUrl = new Uri("/oauth/token", UriKind.Relative),
                Scopes = new Dictionary<string, string>
                {
                    { "read", "Read access" },
                    { "write", "Write access" }
                }
            }
        }
    });

    //options.AddSecurityRequirement(new OpenApiSecurityRequirement
    //{
    //    {
    //        new OpenApiSecurityScheme
    //        {
    //            Reference = new OpenApiReference
    //            {
    //                Type = ReferenceType.SecurityScheme,
    //                Id = "oauth2"
    //            }
    //        },
    //        new[] { "read", "write", "profile" }
    //    }
    //});
});

// Database Configuration (Using In-Memory for demo)
builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseInMemoryDatabase("OAuth2DB"));

// Register Services
builder.Services.AddScoped<IPasswordHasher, PasswordHasher>();
builder.Services.AddScoped<IUserService, UserService>();
builder.Services.AddScoped<IOAuthService, OAuthService>();

// Configure JWT Authentication
var jwtSettings = builder.Configuration.GetSection("JwtSettings");
var secretKey = jwtSettings["SecretKey"];

builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
})
.AddJwtBearer(options =>
{
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateLifetime = true,
        ValidateIssuerSigningKey = true,
        ValidIssuer = jwtSettings["Issuer"],
        ValidAudience = jwtSettings["Audience"],
        IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(secretKey!)),
        ClockSkew = TimeSpan.Zero
    };
});

builder.Services.AddAuthorization();

// CORS Configuration
builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowAll", policy =>
    {
        policy.AllowAnyOrigin()
              .AllowAnyMethod()
              .AllowAnyHeader();
    });
});

var app = builder.Build();

// Seed Database
using (var scope = app.Services.CreateScope())
{
    var context = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    var passwordHasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();

    context.Database.EnsureCreated();

    // Update demo user with hashed password
    var demoUser = context.Users.Find(1);
    if (demoUser != null)
    {
        demoUser.PasswordHash = passwordHasher.HashPassword("Demo@123");
        context.SaveChanges();
    }
}

// Configure the HTTP request pipeline
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI(options =>
    {
        options.SwaggerEndpoint("/swagger/v1/swagger.json", "OAuth 2.0 API v1");
        options.OAuthClientId("demo_client_id");
        options.OAuthClientSecret("demo_client_secret");
        options.OAuthAppName("OAuth 2.0 Demo");
    });
}

app.UseHttpsRedirection();

app.UseCors("AllowAll");

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();

Console.WriteLine("╔════════════════════════════════════════════════════════════╗");
Console.WriteLine("║         OAuth 2.0 Authentication API is running!          ║");
Console.WriteLine("╚════════════════════════════════════════════════════════════╝");
Console.WriteLine();
Console.WriteLine("📚 Swagger UI: https://localhost:5001/swagger");
Console.WriteLine();
Console.WriteLine("🔐 Demo OAuth Client:");
Console.WriteLine("   Client ID:     demo_client_id");
Console.WriteLine("   Client Secret: demo_client_secret");
Console.WriteLine();
Console.WriteLine("👤 Demo User:");
Console.WriteLine("   Username: demo");
Console.WriteLine("   Password: Demo@123");
Console.WriteLine();
Console.WriteLine("📖 Supported OAuth 2.0 Flows:");
Console.WriteLine("   1. Authorization Code Flow (with PKCE support)");
Console.WriteLine("   2. Client Credentials Flow");
Console.WriteLine("   3. Refresh Token Flow");
Console.WriteLine();
Console.WriteLine("🔗 OAuth Endpoints:");
Console.WriteLine("   Authorize: GET  /oauth/authorize");
Console.WriteLine("   Login:     POST /oauth/login");
Console.WriteLine("   Token:     POST /oauth/token");
Console.WriteLine("   Revoke:    POST /oauth/revoke");
Console.WriteLine();

app.Run();