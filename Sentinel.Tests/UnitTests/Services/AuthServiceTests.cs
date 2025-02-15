using FluentAssertions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using Sentinel.Application.DTOs.Auth;
using Sentinel.Application.Interfaces;
using Sentinel.Application.Services;
using Sentinel.Domain.Entities;
using Sentinel.Infrastructure.Auth;
using Sentinel.Infrastructure.Persistence;
using Xunit;

namespace Sentinel.Tests.UnitTests.Services;

public class AuthServiceTests
{
    private readonly AppDbContext _dbContext;
    private readonly Mock<UserManager<ApplicationUser>> _userManagerMock;
    private readonly Mock<SignInManager<ApplicationUser>> _signInManagerMock;
    private readonly TokenService _tokenService;
    private readonly Mock<ILogger<AuthService>> _loggerMock;
    private readonly AuthService _authService;

    public AuthServiceTests()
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
            AccessTokenMinutes = 15,
            RefreshTokenDays = 30
        };
        _tokenService = new TokenService(Options.Create(jwtSettings));
        _loggerMock = new Mock<ILogger<AuthService>>();

        var emailServiceMock = new Mock<IEmailService>();

        _authService = new AuthService(
            _userManagerMock.Object,
            _signInManagerMock.Object,
            _tokenService,
            emailServiceMock.Object,
            _dbContext,
            _loggerMock.Object);
    }

    [Fact]
    public async Task RefreshToken_WithValidActiveToken_ShouldRotateAndGenerateNewPair()
    {
        // Arrange
        var user = new ApplicationUser
        {
            Id = Guid.NewGuid(),
            Email = "user@sentinel.local",
            SecurityStamp = Guid.NewGuid().ToString()
        };

        var rawToken = "initial-valid-refresh-token";
        var tokenHash = _tokenService.HashToken(rawToken);

        var tokenEntity = new RefreshToken
        {
            UserId = user.Id,
            User = user,
            TokenHash = tokenHash,
            ExpiresAt = DateTime.UtcNow.AddDays(7),
            CreatedAt = DateTime.UtcNow
        };

        _dbContext.Users.Add(user);
        _dbContext.RefreshTokens.Add(tokenEntity);
        await _dbContext.SaveChangesAsync();

        _userManagerMock.Setup(m => m.GetRolesAsync(It.IsAny<ApplicationUser>()))
            .ReturnsAsync(new List<string> { "User" });

        // Act
        var result = await _authService.RefreshTokenAsync(rawToken);

        // Assert
        result.IsSuccess.Should().BeTrue();
        result.Value!.AccessToken.Should().NotBeNullOrWhiteSpace();
        result.Value.RefreshToken.Should().NotBeNullOrWhiteSpace();
        result.Value.RefreshToken.Should().NotBe(rawToken);

        // Old token should be marked revoked
        var updatedOldToken = await _dbContext.RefreshTokens.FirstAsync(t => t.TokenHash == tokenHash);
        updatedOldToken.IsRevoked.Should().BeTrue();
        updatedOldToken.ReplacedByTokenHash.Should().NotBeNullOrEmpty();

        // New token should be present in database
        var newHash = _tokenService.HashToken(result.Value.RefreshToken!);
        var newRecord = await _dbContext.RefreshTokens.FirstOrDefaultAsync(t => t.TokenHash == newHash);
        newRecord.Should().NotBeNull();
        newRecord!.IsActive.Should().BeTrue();
    }

    [Fact]
    public async Task RefreshToken_WithRevokedToken_ShouldDetectReuseAndRevokeAllSessions()
    {
        // Arrange
        var user = new ApplicationUser
        {
            Id = Guid.NewGuid(),
            Email = "victim@sentinel.local",
            SecurityStamp = Guid.NewGuid().ToString()
        };

        var stolenRawToken = "stolen-already-used-refresh-token";
        var stolenTokenHash = _tokenService.HashToken(stolenRawToken);

        var revokedToken = new RefreshToken
        {
            UserId = user.Id,
            User = user,
            TokenHash = stolenTokenHash,
            ExpiresAt = DateTime.UtcNow.AddDays(7),
            RevokedAt = DateTime.UtcNow.AddMinutes(-10),
            ReplacedByTokenHash = "previously-rotated-hash"
        };

        var activeToken = new RefreshToken
        {
            UserId = user.Id,
            User = user,
            TokenHash = "currently-active-legitimate-token-hash",
            ExpiresAt = DateTime.UtcNow.AddDays(7)
        };

        _dbContext.Users.Add(user);
        _dbContext.RefreshTokens.AddRange(revokedToken, activeToken);
        await _dbContext.SaveChangesAsync();

        _userManagerMock.Setup(m => m.UpdateSecurityStampAsync(It.IsAny<ApplicationUser>()))
            .ReturnsAsync(IdentityResult.Success);

        // Act - Attacker attempts to replay old token
        var result = await _authService.RefreshTokenAsync(stolenRawToken);

        // Assert
        result.IsFailure.Should().BeTrue();
        result.ErrorMessage.Should().Contain("Security violation");

        // Legitimate active token should now also be revoked
        var activeTokenInDb = await _dbContext.RefreshTokens.FirstAsync(t => t.TokenHash == activeToken.TokenHash);
        activeTokenInDb.IsRevoked.Should().BeTrue();

        _userManagerMock.Verify(m => m.UpdateSecurityStampAsync(It.IsAny<ApplicationUser>()), Times.Once);
    }
}
