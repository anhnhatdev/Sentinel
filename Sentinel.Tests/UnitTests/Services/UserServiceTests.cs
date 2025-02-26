using FluentAssertions;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Moq;
using Sentinel.Application.Services;
using Sentinel.Domain.Entities;
using Xunit;

namespace Sentinel.Tests.UnitTests.Services;

public class UserServiceTests
{
    private readonly Mock<UserManager<ApplicationUser>> _userManagerMock;
    private readonly Mock<RoleManager<IdentityRole<Guid>>> _roleManagerMock;
    private readonly Mock<ILogger<UserService>> _loggerMock;
    private readonly UserService _userService;

    public UserServiceTests()
    {
        var userStoreMock = new Mock<IUserStore<ApplicationUser>>();
        _userManagerMock = new Mock<UserManager<ApplicationUser>>(
            userStoreMock.Object, null!, null!, null!, null!, null!, null!, null!, null!);

        var roleStoreMock = new Mock<IRoleStore<IdentityRole<Guid>>>();
        _roleManagerMock = new Mock<RoleManager<IdentityRole<Guid>>>(
            roleStoreMock.Object, null!, null!, null!, null!);

        _loggerMock = new Mock<ILogger<UserService>>();

        _userService = new UserService(_userManagerMock.Object, _roleManagerMock.Object, _loggerMock.Object);
    }

    [Fact]
    public async Task GetUserByIdAsync_WhenUserExists_ShouldReturnSummaryDto()
    {
        var userId = Guid.NewGuid();
        var user = new ApplicationUser
        {
            Id = userId,
            Email = "admin@sentinel.local",
            FullName = "Master Admin",
            EmailConfirmed = true
        };

        _userManagerMock.Setup(m => m.FindByIdAsync(userId.ToString()))
            .ReturnsAsync(user);
        _userManagerMock.Setup(m => m.GetRolesAsync(user))
            .ReturnsAsync(new List<string> { "Admin" });

        var result = await _userService.GetUserByIdAsync(userId);

        result.IsSuccess.Should().BeTrue();
        result.Value!.Email.Should().Be(user.Email);
        result.Value.Roles.Should().Contain("Admin");
    }

    [Fact]
    public async Task UpdateUserRolesAsync_WhenRoleDoesNotExist_ShouldReturnFailure()
    {
        var userId = Guid.NewGuid();
        var user = new ApplicationUser { Id = userId, Email = "user@sentinel.local" };

        _userManagerMock.Setup(m => m.FindByIdAsync(userId.ToString()))
            .ReturnsAsync(user);

        _roleManagerMock.Setup(m => m.RoleExistsAsync("NonExistentRole"))
            .ReturnsAsync(false);

        var result = await _userService.UpdateUserRolesAsync(userId, new[] { "NonExistentRole" });

        result.IsFailure.Should().BeTrue();
        result.ErrorMessage.Should().Contain("does not exist");
    }

    [Fact]
    public async Task LockUserAsync_WithValidDays_ShouldSetLockoutEndDate()
    {
        var userId = Guid.NewGuid();
        var user = new ApplicationUser { Id = userId, Email = "target@sentinel.local" };

        _userManagerMock.Setup(m => m.FindByIdAsync(userId.ToString()))
            .ReturnsAsync(user);
        _userManagerMock.Setup(m => m.SetLockoutEndDateAsync(user, It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(IdentityResult.Success);
        _userManagerMock.Setup(m => m.UpdateSecurityStampAsync(user))
            .ReturnsAsync(IdentityResult.Success);

        var result = await _userService.LockUserAsync(userId, 7);

        result.IsSuccess.Should().BeTrue();
        _userManagerMock.Verify(m => m.SetLockoutEndDateAsync(user, It.IsAny<DateTimeOffset>()), Times.Once);
        _userManagerMock.Verify(m => m.UpdateSecurityStampAsync(user), Times.Once);
    }
}
