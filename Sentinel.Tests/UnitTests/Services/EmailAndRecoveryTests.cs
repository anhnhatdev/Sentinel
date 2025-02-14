using FluentAssertions;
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

public class EmailAndRecoveryTests
{
    private readonly AppDbContext _dbContext;
    private readonly Mock<UserManager<ApplicationUser>> _userManagerMock;
    private readonly Mock<SignInManager<ApplicationUser>> _signInManagerMock;
    private readonly Mock<IEmailService> _emailServiceMock;
    private readonly TokenService _tokenService;
    private readonly Mock<ILogger<AuthService>> _loggerMock;
    private readonly AuthService _authService;

    public EmailAndRecoveryTests()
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

        _emailServiceMock = new Mock<IEmailService>();

        var jwtSettings = new JwtSettings
        {
            SecretKey = "TestSecretKeyForTestingJwtTokens_MustBeAtLeast256BitsLong!",
            Issuer = "Sentinel",
            Audience = "SentinelClient"
        };
        _tokenService = new TokenService(Options.Create(jwtSettings));
        _loggerMock = new Mock<ILogger<AuthService>>();

        _authService = new AuthService(
            _userManagerMock.Object,
            _signInManagerMock.Object,
            _tokenService,
            _emailServiceMock.Object,
            _dbContext,
            _loggerMock.Object);
    }

    [Fact]
    public async Task ConfirmEmail_WithValidUserAndToken_ShouldSucceed()
    {
        var user = new ApplicationUser
        {
            Id = Guid.NewGuid(),
            Email = "confirm@sentinel.local"
        };

        _userManagerMock.Setup(m => m.FindByIdAsync(user.Id.ToString()))
            .ReturnsAsync(user);

        _userManagerMock.Setup(m => m.ConfirmEmailAsync(user, It.IsAny<string>()))
            .ReturnsAsync(IdentityResult.Success);

        var result = await _authService.ConfirmEmailAsync(user.Id, "sample-token-123");

        result.IsSuccess.Should().BeTrue();
        _userManagerMock.Verify(m => m.ConfirmEmailAsync(user, It.IsAny<string>()), Times.Once);
    }

    [Fact]
    public async Task ResetPassword_WithValidToken_ShouldSucceedAndRevokeSessions()
    {
        var user = new ApplicationUser
        {
            Id = Guid.NewGuid(),
            Email = "reset@sentinel.local",
            SecurityStamp = Guid.NewGuid().ToString()
        };

        _dbContext.Users.Add(user);
        await _dbContext.SaveChangesAsync();

        _userManagerMock.Setup(m => m.FindByEmailAsync(user.Email))
            .ReturnsAsync(user);
        _userManagerMock.Setup(m => m.FindByIdAsync(user.Id.ToString()))
            .ReturnsAsync(user);
        _userManagerMock.Setup(m => m.ResetPasswordAsync(user, It.IsAny<string>(), "NewSecurePassword123!"))
            .ReturnsAsync(IdentityResult.Success);
        _userManagerMock.Setup(m => m.UpdateSecurityStampAsync(user))
            .ReturnsAsync(IdentityResult.Success);

        var request = new ResetPasswordRequest
        {
            Email = user.Email,
            Token = "valid-reset-token",
            NewPassword = "NewSecurePassword123!"
        };

        var result = await _authService.ResetPasswordAsync(request);

        result.IsSuccess.Should().BeTrue();
        _userManagerMock.Verify(m => m.UpdateSecurityStampAsync(user), Times.Once);
    }
}
