using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using OtpNet;
using QRCoder;
using Sentinel.Application.DTOs.Auth;
using Sentinel.Application.DTOs.Mfa;
using Sentinel.Application.Interfaces;
using Sentinel.Domain.Common;
using Sentinel.Domain.Entities;
using Sentinel.Infrastructure.Security;

namespace Sentinel.Infrastructure.Auth;

public class MfaService : IMfaService
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly ITokenService _tokenService;
    private readonly IEncryptionService _encryptionService;
    private readonly DbContext _dbContext;
    private readonly ILogger<MfaService> _logger;

    public MfaService(
        UserManager<ApplicationUser> userManager,
        SignInManager<ApplicationUser> signInManager,
        ITokenService tokenService,
        IEncryptionService encryptionService,
        DbContext dbContext,
        ILogger<MfaService> logger)
    {
        _userManager = userManager;
        _signInManager = signInManager;
        _tokenService = tokenService;
        _encryptionService = encryptionService;
        _dbContext = dbContext;
        _logger = logger;
    }

    public async Task<Result<MfaEnrollResponse>> EnrollMfaAsync(Guid userId)
    {
        var user = await _userManager.FindByIdAsync(userId.ToString());
        if (user == null)
        {
            return Result<MfaEnrollResponse>.Failure("User not found.");
        }

        // Generate 20-byte (160 bit) secret key for TOTP
        var secretKeyBytes = KeyGeneration.GenerateRandomKey(20);
        var base32Secret = Base32Encoding.ToString(secretKeyBytes);

        // Encrypt secret before storing in user record
        user.MfaSecretKey = _encryptionService.Encrypt(base32Secret);
        await _userManager.UpdateAsync(user);

        // Standard otpauth URI
        var appName = "Sentinel";
        var email = user.Email ?? "user";
        var qrCodeUri = $"otpauth://totp/{Uri.EscapeDataString(appName)}:{Uri.EscapeDataString(email)}?secret={base32Secret}&issuer={Uri.EscapeDataString(appName)}&algorithm=SHA1&digits=6&period=30";

        // Generate QR code PNG Base64
        using var qrGenerator = new QRCodeGenerator();
        using var qrCodeData = qrGenerator.CreateQrCode(qrCodeUri, QRCodeGenerator.ECCLevel.Q);
        using var pngQrCode = new PngByteQRCode(qrCodeData);
        var qrCodeBytes = pngQrCode.GetGraphic(20);
        var base64Image = $"data:image/png;base64,{Convert.ToBase64String(qrCodeBytes)}";

        return Result<MfaEnrollResponse>.Success(new MfaEnrollResponse
        {
            SecretKey = base32Secret,
            ManualEntryKey = FormatSecretKey(base32Secret),
            QrCodeUri = qrCodeUri,
            QrCodeBase64Png = base64Image
        });
    }

    public async Task<Result<RecoveryCodesResponse>> VerifyEnrollAsync(Guid userId, string code)
    {
        var user = await _userManager.FindByIdAsync(userId.ToString());
        if (user == null || string.IsNullOrWhiteSpace(user.MfaSecretKey))
        {
            return Result<RecoveryCodesResponse>.Failure("MFA enrollment has not been initiated.");
        }

        var decryptedSecret = _encryptionService.Decrypt(user.MfaSecretKey);
        var secretBytes = Base32Encoding.ToBytes(decryptedSecret);
        var totp = new Totp(secretBytes);

        var isValid = totp.VerifyTotp(code.Trim(), out _, new VerificationWindow(previous: 1, future: 1));
        if (!isValid)
        {
            return Result<RecoveryCodesResponse>.Failure("Invalid authentication code. Please check your authenticator app.");
        }

        user.TwoFactorEnabled = true;
        await _userManager.UpdateAsync(user);

        // Generate 10 single-use recovery codes
        var recoveryCodes = await GenerateAndStoreRecoveryCodesAsync(user.Id);

        _logger.LogInformation("MFA successfully enabled for User {UserId}", user.Id);
        return Result<RecoveryCodesResponse>.Success(new RecoveryCodesResponse { RecoveryCodes = recoveryCodes });
    }

    public async Task<Result<AuthResponse>> VerifyLoginAsync(VerifyMfaLoginRequest request, string? originIp = null)
    {
        var userId = _tokenService.ValidateTempMfaToken(request.TempToken);
        if (userId == null)
        {
            return Result<AuthResponse>.Failure("Invalid or expired MFA session. Please log in again.");
        }

        var user = await _userManager.FindByIdAsync(userId.Value.ToString());
        if (user == null || !user.TwoFactorEnabled)
        {
            return Result<AuthResponse>.Failure("MFA authentication failed.");
        }

        var isVerified = false;

        // Option A: Verify standard 6-digit TOTP code
        if (!string.IsNullOrWhiteSpace(request.Code) && !string.IsNullOrWhiteSpace(user.MfaSecretKey))
        {
            var decryptedSecret = _encryptionService.Decrypt(user.MfaSecretKey);
            var secretBytes = Base32Encoding.ToBytes(decryptedSecret);
            var totp = new Totp(secretBytes);

            isVerified = totp.VerifyTotp(request.Code.Trim(), out _, new VerificationWindow(previous: 1, future: 1));
        }

        // Option B: Verify emergency backup recovery code
        if (!isVerified && !string.IsNullOrWhiteSpace(request.RecoveryCode))
        {
            var cleanRecoveryCode = request.RecoveryCode.Trim().Replace("-", "").ToUpperInvariant();
            var recoveryCodeHash = TokenHasher.Hash(cleanRecoveryCode);

            var codeRecord = await _dbContext.Set<MfaRecoveryCode>()
                .FirstOrDefaultAsync(c => c.UserId == user.Id && c.CodeHash == recoveryCodeHash && c.UsedAt == null);

            if (codeRecord != null)
            {
                codeRecord.UsedAt = DateTime.UtcNow;
                await _dbContext.SaveChangesAsync();
                isVerified = true;
                _logger.LogWarning("User {UserId} used an emergency MFA recovery code to log in.", user.Id);
            }
        }

        if (!isVerified)
        {
            _logger.LogWarning("Failed MFA verification attempt for User {UserId} from IP {Ip}", user.Id, originIp ?? "unknown");
            return Result<AuthResponse>.Failure("Invalid verification code or recovery code.");
        }

        // Success: issue full tokens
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

        _logger.LogInformation("MFA login completed successfully for User {UserId} from IP {Ip}", user.Id, originIp ?? "unknown");
        return Result<AuthResponse>.Success(AuthResponse.Success(accessToken, rawRefreshToken, expiresIn));
    }

    public async Task<Result> DisableMfaAsync(Guid userId, string codeOrPassword)
    {
        var user = await _userManager.FindByIdAsync(userId.ToString());
        if (user == null || !user.TwoFactorEnabled)
        {
            return Result.Failure("MFA is not enabled on this account.");
        }

        var isOtpValid = false;
        if (!string.IsNullOrWhiteSpace(user.MfaSecretKey))
        {
            var decryptedSecret = _encryptionService.Decrypt(user.MfaSecretKey);
            var secretBytes = Base32Encoding.ToBytes(decryptedSecret);
            var totp = new Totp(secretBytes);
            isOtpValid = totp.VerifyTotp(codeOrPassword.Trim(), out _, new VerificationWindow(previous: 1, future: 1));
        }

        var isPasswordValid = await _userManager.CheckPasswordAsync(user, codeOrPassword);

        if (!isOtpValid && !isPasswordValid)
        {
            return Result.Failure("Invalid verification code or password.");
        }

        user.TwoFactorEnabled = false;
        user.MfaSecretKey = null;
        await _userManager.UpdateAsync(user);

        // Delete all recovery codes
        var oldCodes = await _dbContext.Set<MfaRecoveryCode>().Where(c => c.UserId == user.Id).ToListAsync();
        _dbContext.Set<MfaRecoveryCode>().RemoveRange(oldCodes);
        await _dbContext.SaveChangesAsync();

        // Invalidate existing sessions
        await _userManager.UpdateSecurityStampAsync(user);

        _logger.LogInformation("MFA disabled for User {UserId}", user.Id);
        return Result.Success();
    }

    public async Task<Result<RecoveryCodesResponse>> RegenerateRecoveryCodesAsync(Guid userId)
    {
        var user = await _userManager.FindByIdAsync(userId.ToString());
        if (user == null || !user.TwoFactorEnabled)
        {
            return Result<RecoveryCodesResponse>.Failure("MFA must be enabled to generate recovery codes.");
        }

        var codes = await GenerateAndStoreRecoveryCodesAsync(userId);
        _logger.LogInformation("Recovery codes regenerated for User {UserId}", userId);
        return Result<RecoveryCodesResponse>.Success(new RecoveryCodesResponse { RecoveryCodes = codes });
    }

    private async Task<List<string>> GenerateAndStoreRecoveryCodesAsync(Guid userId)
    {
        // Delete previous recovery codes
        var existing = await _dbContext.Set<MfaRecoveryCode>().Where(c => c.UserId == userId).ToListAsync();
        _dbContext.Set<MfaRecoveryCode>().RemoveRange(existing);

        var plainCodes = new List<string>();
        for (int i = 0; i < 10; i++)
        {
            var rawBytes = RandomNumberGenerator.GetBytes(6);
            var rawHex = Convert.ToHexString(rawBytes).ToUpperInvariant();
            var formatted = $"{rawHex[..4]}-{rawHex[4..8]}-{rawHex[8..12]}";
            plainCodes.Add(formatted);

            var clean = formatted.Replace("-", "").ToUpperInvariant();
            var hash = TokenHasher.Hash(clean);

            _dbContext.Set<MfaRecoveryCode>().Add(new MfaRecoveryCode
            {
                UserId = userId,
                CodeHash = hash,
                UsedAt = null
            });
        }

        await _dbContext.SaveChangesAsync();
        return plainCodes;
    }

    private static string FormatSecretKey(string base32Key)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < base32Key.Length; i++)
        {
            if (i > 0 && i % 4 == 0) sb.Append(' ');
            sb.Append(base32Key[i]);
        }
        return sb.ToString();
    }
}
