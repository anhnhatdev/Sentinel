using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using Sentinel.Application.Interfaces;
using Sentinel.Application.Services;
using Sentinel.Domain.Entities;
using Sentinel.Infrastructure.Auth;
using Sentinel.Infrastructure.Persistence;
using Sentinel.Infrastructure.Security;

namespace Sentinel.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddInfrastructure(this IServiceCollection services, IConfiguration configuration)
    {
        var connectionString = configuration.GetConnectionString("DefaultConnection") 
            ?? throw new InvalidOperationException("Connection string 'DefaultConnection' is not configured.");

        // EF Core DbContext
        services.AddDbContext<AppDbContext>(options =>
        {
            if (connectionString.Contains(".db", StringComparison.OrdinalIgnoreCase) ||
                (connectionString.Contains("Data Source=", StringComparison.OrdinalIgnoreCase) && !connectionString.Contains("Server=", StringComparison.OrdinalIgnoreCase)))
            {
                options.UseSqlite(connectionString);
            }
            else
            {
                options.UseSqlServer(connectionString, sqlOptions =>
                {
                    sqlOptions.MigrationsAssembly(typeof(AppDbContext).Assembly.FullName);
                    sqlOptions.EnableRetryOnFailure(
                        maxRetryCount: 5,
                        maxRetryDelay: TimeSpan.FromSeconds(10),
                        errorNumbersToAdd: null);
                });
            }
        });

        services.AddScoped<DbContext>(sp => sp.GetRequiredService<AppDbContext>());

        // Identity Core
        services.AddIdentityCore<ApplicationUser>(options =>
            {
                options.Password.RequireDigit = true;
                options.Password.RequireLowercase = true;
                options.Password.RequireUppercase = true;
                options.Password.RequireNonAlphanumeric = true;
                options.Password.RequiredLength = 8;
                options.Password.RequiredUniqueChars = 1;

                options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
                options.Lockout.MaxFailedAccessAttempts = 5;
                options.Lockout.AllowedForNewUsers = true;

                options.User.RequireUniqueEmail = true;
                options.SignIn.RequireConfirmedEmail = false; // Enabled per configuration
            })
            .AddRoles<IdentityRole<Guid>>()
            .AddRoleManager<RoleManager<IdentityRole<Guid>>>()
            .AddEntityFrameworkStores<AppDbContext>()
            .AddSignInManager()
            .AddDefaultTokenProviders();

        // JWT Settings
        var jwtSettings = new JwtSettings();
        configuration.GetSection(JwtSettings.SectionName).Bind(jwtSettings);
        services.Configure<JwtSettings>(configuration.GetSection(JwtSettings.SectionName));

        // Authentication & JWT Bearer
        services.AddAuthentication(options =>
        {
            options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
            options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
        })
        .AddJwtBearer(options =>
        {
            options.RequireHttpsMetadata = false; // set to true in production
            options.SaveToken = true;
            options.TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidIssuer = jwtSettings.Issuer,
                ValidateAudience = true,
                ValidAudience = jwtSettings.Audience,
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSettings.SecretKey)),
                ValidateLifetime = true,
                ClockSkew = TimeSpan.Zero
            };

            // Validate security stamp on each request to support immediate session revocation
            options.Events = new JwtBearerEvents
            {
                OnTokenValidated = async context =>
                {
                    var userManager = context.HttpContext.RequestServices.GetRequiredService<UserManager<ApplicationUser>>();
                    var sub = context.Principal?.FindFirst(System.IdentityModel.Tokens.Jwt.JwtRegisteredClaimNames.Sub)?.Value
                              ?? context.Principal?.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value;
                    var tokenSecurityStamp = context.Principal?.FindFirst("security_stamp")?.Value;

                    if (string.IsNullOrEmpty(sub) || string.IsNullOrEmpty(tokenSecurityStamp))
                    {
                        context.Fail("Invalid token claims.");
                        return;
                    }

                    var user = await userManager.FindByIdAsync(sub);
                    if (user == null || user.SecurityStamp != tokenSecurityStamp)
                    {
                        context.Fail("Token has been revoked or invalidated.");
                    }
                }
            };
        });

        // SendGrid Email Settings & Service
        var sendGridSettings = new Sentinel.Infrastructure.Email.SendGridSettings();
        configuration.GetSection(Sentinel.Infrastructure.Email.SendGridSettings.SectionName).Bind(sendGridSettings);
        services.Configure<Sentinel.Infrastructure.Email.SendGridSettings>(
            configuration.GetSection(Sentinel.Infrastructure.Email.SendGridSettings.SectionName));
        services.AddScoped<IEmailService, Sentinel.Infrastructure.Email.SendGridEmailService>();

        // Google OAuth Settings
        var googleOptions = new Sentinel.Infrastructure.Auth.GoogleAuthOptions();
        configuration.GetSection(Sentinel.Infrastructure.Auth.GoogleAuthOptions.SectionName).Bind(googleOptions);
        services.Configure<Sentinel.Infrastructure.Auth.GoogleAuthOptions>(
            configuration.GetSection(Sentinel.Infrastructure.Auth.GoogleAuthOptions.SectionName));

        // Services
        services.AddSingleton<IEncryptionService, Sentinel.Infrastructure.Security.AesEncryptionService>();
        services.AddSingleton<ITokenService, TokenService>();
        services.AddScoped<IAuthService, AuthService>();
        services.AddScoped<IUserService, UserService>();
        services.AddScoped<IMfaService, Sentinel.Infrastructure.Auth.MfaService>();
        services.AddScoped<IExternalAuthService, Sentinel.Application.Services.ExternalAuthService>();

        return services;
    }
}
