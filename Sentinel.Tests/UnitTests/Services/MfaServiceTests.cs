using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using OtpNet;
using Sentinel.Application.DTOs.Mfa;
using Sentinel.Domain.Entities;
using Sentinel.Infrastructure.Auth;
using Sentinel.Infrastructure.Persistence;
using Sentinel.Infrastructure.Security;
using Xunit;

namespace Sentinel.Tests.UnitTests.Services;

public class MfaServiceTests
{
    private readonly AppDbContext _dbContext;
    private readonly Mock<UserManager<ApplicationUser>> _userManagerMock;
    private readonly Mock<SignInManager<ApplicationUser>> _signInManagerMock;
    private readonly TokenService _tokenService;
    private readonly AesEncryptionService _encryptionService;
    private readonly Mock<ILogger<MfaService>> _loggerMock;
    private readonly MfaService _mfaService;

    public MfaServiceTests()
    {
        var dbOptions = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString())
            .Options;
        _dbContext = new AppDbContext(dbOptions);

        var userStoreMock = new Mock<IUserStore<ApplicationUser>>();
        _userManagerMock = new Mock<UserManager<ApplicationUser>>(
            userStoreMock.Object, null!, null!, null!, null!, null!, null!, null!, null!);

        var contextAccessorMock = new Mock<IHttpContextAccessor>();
        var userPrincipalFactoryMock = new Mock<IUserClaimsPrincipalFactory<ApplicationUser>>();
        _signInManagerMock = new Mock<SignInManager<ApplicationUser>>(
            _userManagerMock.Object, contextAccessorMock.Object, userPrincipalFactoryMock.Object, null!, null!, null!, null!);

        var jwtSettings = new JwtSettings
        {
            SecretKey = "TestSecretKeyForTestingJwtTokens_MustBeAtLeast256BitsLong!",
            Issuer = "Sentinel",
            Audience = "SentinelClient",
            TempTokenMinutes = 2
        };
        _tokenService = new TokenService(Options.Create(jwtSettings));
        _encryptionService = new AesEncryptionService();
        _loggerMock = new Mock<ILogger<MfaService>>();

        _mfaService = new MfaService(
            _userManagerMock.Object,
            _signInManagerMock.Object,
            _tokenService,
            _encryptionService,
            _dbContext,
            _loggerMock.Object);
    }

    [Fact]
    public async Task EnrollMfaAsync_ShouldGenerateBase32SecretAndQrCode()
    {
        var user = new ApplicationUser
        {
            Id = Guid.NewGuid(),
            Email = "mfa-enroll@sentinel.local"
        };

        _userManagerMock.Setup(m => m.FindByIdAsync(user.Id.ToString()))
            .ReturnsAsync(user);
        _userManagerMock.Setup(m => m.UpdateAsync(user))
            .ReturnsAsync(IdentityResult.Success);

        var result = await _mfaService.EnrollMfaAsync(user.Id);

        result.IsSuccess.Should().BeTrue();
        result.Value!.SecretKey.Should().NotBeNullOrWhiteSpace();
        result.Value.QrCodeUri.Should().Contain("otpauth://totp/Sentinel");
        result.Value.QrCodeBase64Png.Should().StartWith("data:image/png;base64,");

        user.MfaSecretKey.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task VerifyEnrollAsync_WithValidTotpCode_ShouldEnableTwoFactorAndReturn10RecoveryCodes()
    {
        var rawSecretBytes = KeyGeneration.GenerateRandomKey(20);
        var base32Secret = Base32Encoding.ToString(rawSecretBytes);
        var encryptedSecret = _encryptionService.Encrypt(base32Secret);

        var user = new ApplicationUser
        {
            Id = Guid.NewGuid(),
            Email = "mfa-verify@sentinel.local",
            MfaSecretKey = encryptedSecret,
            TwoFactorEnabled = false
        };

        _userManagerMock.Setup(m => m.FindByIdAsync(user.Id.ToString()))
            .ReturnsAsync(user);
        _userManagerMock.Setup(m => m.UpdateAsync(user))
            .ReturnsAsync(IdentityResult.Success);

        var totp = new Totp(rawSecretBytes);
        var currentCode = totp.ComputeTotp();

        var result = await _mfaService.VerifyEnrollAsync(user.Id, currentCode);

        result.IsSuccess.Should().BeTrue();
        result.Value!.RecoveryCodes.Should().HaveCount(10);
        user.TwoFactorEnabled.Should().BeTrue();

        var storedRecoveryCodes = await _dbContext.MfaRecoveryCodes.Where(c => c.UserId == user.Id).ToListAsync();
        storedRecoveryCodes.Should().HaveCount(10);
        storedRecoveryCodes.All(c => !c.IsUsed).Should().BeTrue();
    }

    [Fact]
    public async Task VerifyLoginAsync_WithEmergencyRecoveryCode_ShouldAuthenticateAndMarkCodeUsed()
    {
        var user = new ApplicationUser
        {
            Id = Guid.NewGuid(),
            Email = "mfa-recovery@sentinel.local",
            TwoFactorEnabled = true,
            SecurityStamp = Guid.NewGuid().ToString()
        };

        var plainRecoveryCode = "ABCD-1234-EFGH";
        var cleanCode = plainRecoveryCode.Replace("-", "").ToUpperInvariant();
        var hashedRecoveryCode = TokenHasher.Hash(cleanCode);

        var recoveryRecord = new MfaRecoveryCode
        {
            UserId = user.Id,
            CodeHash = hashedRecoveryCode,
            UsedAt = null
        };

        _dbContext.Users.Add(user);
        _dbContext.MfaRecoveryCodes.Add(recoveryRecord);
        await _dbContext.SaveChangesAsync();

        _userManagerMock.Setup(m => m.FindByIdAsync(user.Id.ToString()))
            .ReturnsAsync(user);
        _userManagerMock.Setup(m => m.GetRolesAsync(user))
            .ReturnsAsync(new List<string> { "User" });

        var tempToken = _tokenService.GenerateTempMfaToken(user);

        var request = new VerifyMfaLoginRequest
        {
            TempToken = tempToken,
            RecoveryCode = plainRecoveryCode
        };

        var result = await _mfaService.VerifyLoginAsync(request);

        result.IsSuccess.Should().BeTrue();
        result.Value!.AccessToken.Should().NotBeNullOrWhiteSpace();
        result.Value.RefreshToken.Should().NotBeNullOrWhiteSpace();

        var updatedRecord = await _dbContext.MfaRecoveryCodes.FirstAsync(c => c.Id == recoveryRecord.Id);
        updatedRecord.IsUsed.Should().BeTrue();
    }
}
