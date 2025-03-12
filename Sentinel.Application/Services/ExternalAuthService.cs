using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sentinel.Application.DTOs.Auth;
using Sentinel.Application.Interfaces;
using Sentinel.Domain.Common;
using Sentinel.Domain.Entities;
using Sentinel.Domain.Enums;

namespace Sentinel.Application.Services;

public class ExternalAuthService : IExternalAuthService
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly ITokenService _tokenService;
    private readonly DbContext _dbContext;
    private readonly ILogger<ExternalAuthService> _logger;

    public ExternalAuthService(
        UserManager<ApplicationUser> userManager,
        ITokenService tokenService,
        DbContext dbContext,
        ILogger<ExternalAuthService> logger)
    {
        _userManager = userManager;
        _tokenService = tokenService;
        _dbContext = dbContext;
        _logger = logger;
    }

    public async Task<Result<AuthResponse>> HandleExternalLoginAsync(ClaimsPrincipal principal, string provider, string? originIp = null)
    {
        if (principal == null || !principal.Identity?.IsAuthenticated == true)
        {
            return Result<AuthResponse>.Failure("External authentication failed or was cancelled.");
        }

        var providerKey = principal.FindFirst(ClaimTypes.NameIdentifier)?.Value
                          ?? principal.FindFirst("sub")?.Value;

        var email = principal.FindFirst(ClaimTypes.Email)?.Value
                    ?? principal.FindFirst("email")?.Value;

        var fullName = principal.FindFirst(ClaimTypes.Name)?.Value
                       ?? principal.FindFirst("name")?.Value;

        if (string.IsNullOrWhiteSpace(providerKey) || string.IsNullOrWhiteSpace(email))
        {
            _logger.LogWarning("External login missing provider key or email claims from provider {Provider}", provider);
            return Result<AuthResponse>.Failure("Missing required claims from external provider.");
        }

        // Verify email_verified claim if present
        var emailVerifiedClaim = principal.FindFirst("email_verified")?.Value;
        if (emailVerifiedClaim != null && !bool.TryParse(emailVerifiedClaim, out var isVerified) && !isVerified)
        {
            _logger.LogWarning("External login attempt with unverified email: {Email} via {Provider}", email, provider);
            return Result<AuthResponse>.Failure("Your external email account has not been verified.");
        }

        var loginInfo = new UserLoginInfo(provider, providerKey, provider);

        // 1. Check if user already linked with this external provider key
        var user = await _userManager.FindByLoginAsync(loginInfo.LoginProvider, loginInfo.ProviderKey);

        if (user == null)
        {
            // 2. Check if user with same email already exists in system (Identity Linking)
            user = await _userManager.FindByEmailAsync(email);

            if (user != null)
            {
                // Link external login to existing account
                var addLoginResult = await _userManager.AddLoginAsync(user, loginInfo);
                if (!addLoginResult.Succeeded)
                {
                    _logger.LogError("Failed to link {Provider} login to user {Email}", provider, email);
                    return Result<AuthResponse>.Failure("Failed to link external provider to existing account.");
                }

                // If email was previously unconfirmed, Google verification satisfies it
                if (!user.EmailConfirmed)
                {
                    user.EmailConfirmed = true;
                    await _userManager.UpdateAsync(user);
                }

                _logger.LogInformation("Successfully linked {Provider} login to existing user {Email}", provider, email);
            }
            else
            {
                // 3. Create new user account for external login
                user = new ApplicationUser
                {
                    UserName = email,
                    Email = email,
                    FullName = fullName,
                    EmailConfirmed = true, // External identity provider has verified email
                    SecurityStamp = Guid.NewGuid().ToString()
                };

                var createResult = await _userManager.CreateAsync(user);
                if (!createResult.Succeeded)
                {
                    var errors = string.Join(", ", createResult.Errors.Select(e => e.Description));
                    return Result<AuthResponse>.Failure($"Failed to create user account: {errors}");
                }

                await _userManager.AddToRoleAsync(user, AppRole.User.ToString());
                await _userManager.AddLoginAsync(user, loginInfo);

                _logger.LogInformation("Created new user account from {Provider} login: {Email}", provider, email);
            }
        }

        // Check for MFA if user has it enabled
        if (user.TwoFactorEnabled)
        {
            var tempToken = _tokenService.GenerateTempMfaToken(user);
            return Result<AuthResponse>.Success(AuthResponse.MfaChallenge(tempToken));
        }

        // Issue tokens
        var roles = await _userManager.GetRolesAsync(user);
        var (accessToken, expiresIn) = await _tokenService.GenerateAccessTokenAsync(user, roles);
        var rawRefreshToken = _tokenService.GenerateRefreshToken();
        var tokenHash = _tokenService.HashToken(rawRefreshToken);

        var refreshTokenEntity = new RefreshToken
        {
            UserId = user.Id,
            TokenHash = tokenHash,
            ExpiresAt = DateTime.UtcNow.AddDays(30),
            CreatedAt = DateTime.UtcNow,
            CreatedByIp = originIp
        };

        _dbContext.Set<RefreshToken>().Add(refreshTokenEntity);
        await _dbContext.SaveChangesAsync();

        return Result<AuthResponse>.Success(AuthResponse.Success(accessToken, rawRefreshToken, expiresIn));
    }
}
