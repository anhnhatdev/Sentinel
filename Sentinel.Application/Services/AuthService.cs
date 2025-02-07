using System.Collections.Concurrent;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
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
    private readonly IEmailService _emailService;
    private readonly DbContext _dbContext;
    private readonly ILogger<AuthService> _logger;

    // Per-user semaphore to prevent concurrent refresh race conditions
    private static readonly ConcurrentDictionary<Guid, SemaphoreSlim> _userLocks = new();

    public AuthService(
        UserManager<ApplicationUser> userManager,
        SignInManager<ApplicationUser> signInManager,
        ITokenService tokenService,
        IEmailService emailService,
        DbContext dbContext,
        ILogger<AuthService> logger)
    {
        _userManager = userManager;
        _signInManager = signInManager;
        _tokenService = tokenService;
        _emailService = emailService;
        _dbContext = dbContext;
        _logger = logger;
    }

    public async Task<Result<string>> RegisterAsync(RegisterRequest request, string? originIp = null, string? clientBaseUrl = null)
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
            EmailConfirmed = false,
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

        // Generate email confirmation token and send verification email
        try
        {
            var token = await _userManager.GenerateEmailConfirmationTokenAsync(user);
            var encodedToken = WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(token));
            var baseUrl = !string.IsNullOrWhiteSpace(clientBaseUrl) ? clientBaseUrl.TrimEnd('/') : "http://localhost:5000";
            var confirmationLink = $"{baseUrl}/api/auth/confirm-email?userId={user.Id}&token={encodedToken}";

            await _emailService.SendEmailConfirmationAsync(user.Email, confirmationLink);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to send confirmation email to {Email}", user.Email);
        }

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
            var token = await _dbContext.Set<RefreshToken>()
                .Include(t => t.User)
                .FirstOrDefaultAsync(t => t.Id == existingToken.Id);

            if (token == null)
            {
                return Result<AuthResponse>.Failure("Invalid refresh token.");
            }

            if (token.IsRevoked)
            {
                _logger.LogWarning(
                    "SECURITY ALERT: Refresh token reuse detected for User {UserId} ({Email}) from IP {Ip}! Revoking all active sessions.",
                    token.UserId, token.User.Email, originIp ?? "unknown");

                var activeTokens = await _dbContext.Set<RefreshToken>()
                    .Where(t => t.UserId == token.UserId && t.RevokedAt == null)
                    .ToListAsync();

                foreach (var active in activeTokens)
                {
                    active.RevokedAt = DateTime.UtcNow;
                    active.ReplacedByTokenHash = "REVOKED_TOKEN_REUSE_DETECTED";
                }

                await _userManager.UpdateSecurityStampAsync(token.User);
                await _dbContext.SaveChangesAsync();

                return Result<AuthResponse>.Failure("Security violation: compromised refresh token detected. All active sessions have been terminated.");
            }

            if (token.IsExpired)
            {
                return Result<AuthResponse>.Failure("Refresh token has expired. Please log in again.");
            }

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

        var activeTokens = await _dbContext.Set<RefreshToken>()
            .Where(t => t.UserId == userId && t.RevokedAt == null)
            .ToListAsync();

        foreach (var t in activeTokens)
        {
            t.RevokedAt = DateTime.UtcNow;
            t.ReplacedByTokenHash = "REVOKED_LOGOUT_ALL";
        }

        await _userManager.UpdateSecurityStampAsync(user);
        await _dbContext.SaveChangesAsync();

        _logger.LogInformation("All sessions revoked (security stamp reset) for User {UserId}", userId);
        return Result.Success();
    }

    public async Task<Result> ConfirmEmailAsync(Guid userId, string token)
    {
        var user = await _userManager.FindByIdAsync(userId.ToString());
        if (user == null)
        {
            return Result.Failure("Invalid confirmation link or user not found.");
        }

        string rawToken;
        try
        {
            var decodedBytes = WebEncoders.Base64UrlDecode(token);
            rawToken = Encoding.UTF8.GetString(decodedBytes);
        }
        catch
        {
            rawToken = token;
        }

        var result = await _userManager.ConfirmEmailAsync(user, rawToken);
        if (!result.Succeeded)
        {
            var errors = string.Join(", ", result.Errors.Select(e => e.Description));
            return Result.Failure($"Email verification failed: {errors}");
        }

        _logger.LogInformation("Email confirmed successfully for User {Email}", user.Email);
        return Result.Success();
    }

    public async Task<Result> ForgotPasswordAsync(string email, string? clientBaseUrl = null)
    {
        var user = await _userManager.FindByEmailAsync(email);
        if (user == null)
        {
            // Return success anyway to avoid user enumeration attacks
            return Result.Success();
        }

        try
        {
            var token = await _userManager.GeneratePasswordResetTokenAsync(user);
            var encodedToken = WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(token));
            var baseUrl = !string.IsNullOrWhiteSpace(clientBaseUrl) ? clientBaseUrl.TrimEnd('/') : "http://localhost:5000";
            var resetLink = $"{baseUrl}/api/auth/reset-password?email={Uri.EscapeDataString(user.Email!)}&token={encodedToken}";

            await _emailService.SendPasswordResetAsync(user.Email!, resetLink);
            _logger.LogInformation("Password reset link sent to {Email}", user.Email);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to send password reset email to {Email}", user.Email);
        }

        return Result.Success();
    }

    public async Task<Result> ResetPasswordAsync(ResetPasswordRequest request)
    {
        var user = await _userManager.FindByEmailAsync(request.Email);
        if (user == null)
        {
            return Result.Failure("Invalid request.");
        }

        string rawToken;
        try
        {
            var decodedBytes = WebEncoders.Base64UrlDecode(request.Token);
            rawToken = Encoding.UTF8.GetString(decodedBytes);
        }
        catch
        {
            rawToken = request.Token;
        }

        var result = await _userManager.ResetPasswordAsync(user, rawToken, request.NewPassword);
        if (!result.Succeeded)
        {
            var errors = string.Join(", ", result.Errors.Select(e => e.Description));
            return Result.Failure($"Password reset failed: {errors}");
        }

        // Invalidate existing sessions on password change
        await RevokeAllSessionsAsync(user.Id);

        _logger.LogInformation("Password reset successfully for User {Email}. All sessions revoked.", user.Email);
        return Result.Success();
    }
}
