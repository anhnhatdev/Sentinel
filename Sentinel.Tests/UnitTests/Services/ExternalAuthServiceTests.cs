using System.Security.Claims;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using Sentinel.Application.Services;
using Sentinel.Domain.Entities;
using Sentinel.Infrastructure.Auth;
using Sentinel.Infrastructure.Persistence;
using Xunit;

namespace Sentinel.Tests.UnitTests.Services;

public class ExternalAuthServiceTests
{
    private readonly AppDbContext _dbContext;
    private readonly Mock<UserManager<ApplicationUser>> _userManagerMock;
    private readonly TokenService _tokenService;
    private readonly Mock<ILogger<ExternalAuthService>> _loggerMock;
    private readonly ExternalAuthService _externalAuthService;

    public ExternalAuthServiceTests()
    {
        var dbOptions = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString())
            .Options;
        _dbContext = new AppDbContext(dbOptions);

        var userStoreMock = new Mock<IUserStore<ApplicationUser>>();
        _userManagerMock = new Mock<UserManager<ApplicationUser>>(
            userStoreMock.Object, null!, null!, null!, null!, null!, null!, null!, null!);

        var jwtSettings = new JwtSettings
        {
            SecretKey = "TestSecretKeyForTestingJwtTokens_MustBeAtLeast256BitsLong!",
            Issuer = "Sentinel",
            Audience = "SentinelClient"
        };
        _tokenService = new TokenService(Options.Create(jwtSettings));
        _loggerMock = new Mock<ILogger<ExternalAuthService>>();

        _externalAuthService = new ExternalAuthService(
            _userManagerMock.Object,
            _tokenService,
            _dbContext,
            _loggerMock.Object);
    }

    [Fact]
    public async Task HandleExternalLoginAsync_WithExistingEmail_ShouldLinkAccountAndReturnTokens()
    {
        var existingUser = new ApplicationUser
        {
            Id = Guid.NewGuid(),
            Email = "googleuser@sentinel.local",
            EmailConfirmed = false,
            SecurityStamp = Guid.NewGuid().ToString()
        };

        _dbContext.Users.Add(existingUser);
        await _dbContext.SaveChangesAsync();

        _userManagerMock.Setup(m => m.FindByLoginAsync("Google", "google-sub-12345"))
            .ReturnsAsync((ApplicationUser?)null);

        _userManagerMock.Setup(m => m.FindByEmailAsync("googleuser@sentinel.local"))
            .ReturnsAsync(existingUser);

        _userManagerMock.Setup(m => m.AddLoginAsync(existingUser, It.IsAny<UserLoginInfo>()))
            .ReturnsAsync(IdentityResult.Success);

        _userManagerMock.Setup(m => m.UpdateAsync(existingUser))
            .ReturnsAsync(IdentityResult.Success);

        _userManagerMock.Setup(m => m.GetRolesAsync(existingUser))
            .ReturnsAsync(new List<string> { "User" });

        var identity = new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.NameIdentifier, "google-sub-12345"),
            new Claim(ClaimTypes.Email, "googleuser@sentinel.local"),
            new Claim(ClaimTypes.Name, "Google Test User"),
            new Claim("email_verified", "true")
        }, "Google");
        var principal = new ClaimsPrincipal(identity);

        var result = await _externalAuthService.HandleExternalLoginAsync(principal, "Google");

        result.IsSuccess.Should().BeTrue();
        result.Value!.AccessToken.Should().NotBeNullOrWhiteSpace();
        result.Value.RefreshToken.Should().NotBeNullOrWhiteSpace();

        existingUser.EmailConfirmed.Should().BeTrue();
        _userManagerMock.Verify(m => m.AddLoginAsync(existingUser, It.IsAny<UserLoginInfo>()), Times.Once);
    }

    [Fact]
    public async Task HandleExternalLoginAsync_WithNewUser_ShouldCreateUserAndLink()
    {
        _userManagerMock.Setup(m => m.FindByLoginAsync("Google", "new-sub-67890"))
            .ReturnsAsync((ApplicationUser?)null);

        _userManagerMock.Setup(m => m.FindByEmailAsync("newuser@sentinel.local"))
            .ReturnsAsync((ApplicationUser?)null);

        _userManagerMock.Setup(m => m.CreateAsync(It.IsAny<ApplicationUser>()))
            .ReturnsAsync(IdentityResult.Success);

        _userManagerMock.Setup(m => m.AddToRoleAsync(It.IsAny<ApplicationUser>(), "User"))
            .ReturnsAsync(IdentityResult.Success);

        _userManagerMock.Setup(m => m.AddLoginAsync(It.IsAny<ApplicationUser>(), It.IsAny<UserLoginInfo>()))
            .ReturnsAsync(IdentityResult.Success);

        _userManagerMock.Setup(m => m.GetRolesAsync(It.IsAny<ApplicationUser>()))
            .ReturnsAsync(new List<string> { "User" });

        var identity = new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.NameIdentifier, "new-sub-67890"),
            new Claim(ClaimTypes.Email, "newuser@sentinel.local"),
            new Claim(ClaimTypes.Name, "New Google User"),
            new Claim("email_verified", "true")
        }, "Google");
        var principal = new ClaimsPrincipal(identity);

        var result = await _externalAuthService.HandleExternalLoginAsync(principal, "Google");

        result.IsSuccess.Should().BeTrue();
        result.Value!.AccessToken.Should().NotBeNullOrWhiteSpace();

        _userManagerMock.Verify(m => m.CreateAsync(It.Is<ApplicationUser>(u => u.Email == "newuser@sentinel.local" && u.EmailConfirmed)), Times.Once);
        _userManagerMock.Verify(m => m.AddToRoleAsync(It.IsAny<ApplicationUser>(), "User"), Times.Once);
        _userManagerMock.Verify(m => m.AddLoginAsync(It.IsAny<ApplicationUser>(), It.IsAny<UserLoginInfo>()), Times.Once);
    }
}
