using System.Collections.Concurrent;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sentinel.Application.DTOs.Auth;
using Sentinel.Application.Interfaces;
using Sentinel.Domain.Common;
using Sentinel.Domain.Entities;
using Sentinel.Domain.Enums;

namespace Sentinel.Application.Services;

public class AuthService : IAuthService
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly ITokenService _tokenService;
    private readonly DbContext _dbContext;
    private readonly ILogger<AuthService> _logger;

    // Per-user semaphore to prevent concurrent refresh race conditions
    private static readonly ConcurrentDictionary<Guid, SemaphoreSlim> _userLocks = new();

    public AuthService(
        UserManager<ApplicationUser> userManager,
        SignInManager<ApplicationUser> signInManager,
        ITokenService tokenService,
        DbContext dbContext,
        ILogger<AuthService> logger)
    {
        _userManager = userManager;
        _signInManager = signInManager;
        _tokenService = tokenService;
        _dbContext = dbContext;
        _logger = logger;
    }

    public async Task<Result<string>> RegisterAsync(RegisterRequest request, string? originIp = null)
    {
        var existingUser = await _userManager.FindByEmailAsync(request.Email);
        if (existingUser != null)
        {
            return Result<string>.Failure("An account with this email address already exists.");
        }

        var user = new ApplicationUser
        {
            UserName = request.Email,
            Email = request.Email,
            FullName = request.FullName,
            EmailConfirmed = false, // Email confirmation handled in phase 2.5
            SecurityStamp = Guid.NewGuid().ToString()
        };

        var createResult = await _userManager.CreateAsync(user, request.Password);
        if (!createResult.Succeeded)
        {
            var errors = string.Join(", ", createResult.Errors.Select(e => e.Description));
            return Result<string>.Failure($"Registration failed: {errors}");
        }

        // Assign default User role
        await _userManager.AddToRoleAsync(user, AppRole.User.ToString());

        _logger.LogInformation("User registered successfully: {Email} from IP {Ip}", request.Email, originIp ?? "unknown");
        return Result<string>.Success(user.Id.ToString());
    }

    public async Task<Result<AuthResponse>> LoginAsync(LoginRequest request, string? originIp = null)
    {
        var user = await _userManager.FindByEmailAsync(request.Email);
        if (user == null)
        {
            _logger.LogWarning("Login attempt for non-existent user: {Email} from IP {Ip}", request.Email, originIp ?? "unknown");
            return Result<AuthResponse>.Failure("Invalid email or password.");
        }

        var signInResult = await _signInManager.CheckPasswordSignInAsync(user, request.Password, lockoutOnFailure: true);

        if (signInResult.IsLockedOut)
        {
            _logger.LogWarning("User account locked out due to multiple failed attempts: {Email} from IP {Ip}", request.Email, originIp ?? "unknown");
            return Result<AuthResponse>.Failure("Account is locked due to multiple failed login attempts. Please try again later.");
        }

        if (signInResult.IsNotAllowed)
        {
            return Result<AuthResponse>.Failure("Account is not allowed to sign in. Please verify your email address.");
        }

        if (!signInResult.Succeeded)
        {
            _logger.LogWarning("Failed login attempt for user: {Email} from IP {Ip}", request.Email, originIp ?? "unknown");
            return Result<AuthResponse>.Failure("Invalid email or password.");
        }

        // Check if MFA is enabled on account
        if (user.TwoFactorEnabled)
        {
            _logger.LogInformation("User {Email} authenticated credentials; challenge MFA required.", user.Email);
            var tempToken = _tokenService.GenerateTempMfaToken(user);
            return Result<AuthResponse>.Success(AuthResponse.MfaChallenge(tempToken));
        }

        // Generate tokens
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

        _logger.LogInformation("User logged in successfully: {Email} from IP {Ip}", user.Email, originIp ?? "unknown");
        return Result<AuthResponse>.Success(AuthResponse.Success(accessToken, rawRefreshToken, expiresIn));
    }

    public async Task<Result<AuthResponse>> RefreshTokenAsync(string rawRefreshToken, string? originIp = null)
    {
        if (string.IsNullOrWhiteSpace(rawRefreshToken))
        {
            return Result<AuthResponse>.Failure("Refresh token is required.");
        }

        var tokenHash = _tokenService.HashToken(rawRefreshToken);
        var existingToken = await _dbContext.Set<RefreshToken>()
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash);

        if (existingToken == null)
        {
            _logger.LogWarning("Attempt to refresh with non-existent token hash from IP {Ip}", originIp ?? "unknown");
            return Result<AuthResponse>.Failure("Invalid refresh token.");
        }

        var userLock = _userLocks.GetOrAdd(existingToken.UserId, _ => new SemaphoreSlim(1, 1));
        await userLock.WaitAsync();

        try
        {
            // Re-fetch token within lock to guard against parallel races
            var token = await _dbContext.Set<RefreshToken>()
                .Include(t => t.User)
                .FirstOrDefaultAsync(t => t.Id == existingToken.Id);

            if (token == null)
            {
                return Result<AuthResponse>.Failure("Invalid refresh token.");
            }

            // TOKEN REUSE DETECTION
            if (token.IsRevoked)
            {
                _logger.LogWarning(
                    "SECURITY ALERT: Refresh token reuse detected for User {UserId} ({Email}) from IP {Ip}! Revoking all active sessions.",
                    token.UserId, token.User.Email, originIp ?? "unknown");

                // Revoke all active refresh tokens for this user
                var activeTokens = await _dbContext.Set<RefreshToken>()
                    .Where(t => t.UserId == token.UserId && t.RevokedAt == null)
                    .ToListAsync();

                foreach (var active in activeTokens)
                {
                    active.RevokedAt = DateTime.UtcNow;
                    active.ReplacedByTokenHash = "REVOKED_TOKEN_REUSE_DETECTED";
                }

                // Invalidate security stamp
                await _userManager.UpdateSecurityStampAsync(token.User);
                await _dbContext.SaveChangesAsync();

                return Result<AuthResponse>.Failure("Security violation: compromised refresh token detected. All active sessions have been terminated.");
            }

            if (token.IsExpired)
            {
                return Result<AuthResponse>.Failure("Refresh token has expired. Please log in again.");
            }

            // Valid active token: rotate it
            var newRawRefreshToken = _tokenService.GenerateRefreshToken();
            var newTokenHash = _tokenService.HashToken(newRawRefreshToken);

            token.RevokedAt = DateTime.UtcNow;
            token.ReplacedByTokenHash = newTokenHash;

            var newRefreshTokenEntity = new RefreshToken
            {
                UserId = token.UserId,
                TokenHash = newTokenHash,
                ExpiresAt = DateTime.UtcNow.AddDays(30),
                CreatedAt = DateTime.UtcNow,
                CreatedByIp = originIp
            };

            _dbContext.Set<RefreshToken>().Add(newRefreshTokenEntity);
            await _dbContext.SaveChangesAsync();

            var roles = await _userManager.GetRolesAsync(token.User);
            var (newAccessToken, expiresIn) = await _tokenService.GenerateAccessTokenAsync(token.User, roles);

            _logger.LogInformation("Refresh token rotated successfully for User {UserId} from IP {Ip}", token.UserId, originIp ?? "unknown");
            return Result<AuthResponse>.Success(AuthResponse.Success(newAccessToken, newRawRefreshToken, expiresIn));
        }
        finally
        {
            userLock.Release();
        }
    }

    public async Task<Result> RevokeTokenAsync(string rawRefreshToken, string? originIp = null)
    {
        if (string.IsNullOrWhiteSpace(rawRefreshToken))
        {
            return Result.Failure("Token is required.");
        }

        var tokenHash = _tokenService.HashToken(rawRefreshToken);
        var token = await _dbContext.Set<RefreshToken>().FirstOrDefaultAsync(t => t.TokenHash == tokenHash);

        if (token == null)
        {
            return Result.Failure("Token not found.");
        }

        if (token.IsActive)
        {
            token.RevokedAt = DateTime.UtcNow;
            token.ReplacedByTokenHash = "REVOKED_BY_USER_LOGOUT";
            await _dbContext.SaveChangesAsync();
            _logger.LogInformation("Refresh token revoked for User {UserId} from IP {Ip}", token.UserId, originIp ?? "unknown");
        }

        return Result.Success();
    }

    public async Task<Result> RevokeAllSessionsAsync(Guid userId)
    {
        var user = await _userManager.FindByIdAsync(userId.ToString());
        if (user == null)
        {
            return Result.Failure("User not found.");
        }

        // Revoke all active refresh tokens
        var activeTokens = await _dbContext.Set<RefreshToken>()
            .Where(t => t.UserId == userId && t.RevokedAt == null)
            .ToListAsync();

        foreach (var t in activeTokens)
        {
            t.RevokedAt = DateTime.UtcNow;
            t.ReplacedByTokenHash = "REVOKED_LOGOUT_ALL";
        }

        // Invalidate JWT security stamp
        await _userManager.UpdateSecurityStampAsync(user);
        await _dbContext.SaveChangesAsync();

        _logger.LogInformation("All sessions revoked (security stamp reset) for User {UserId}", userId);
        return Result.Success();
    }
}
