using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sentinel.Application.DTOs.Users;
using Sentinel.Application.Interfaces;
using Sentinel.Domain.Common;
using Sentinel.Domain.Entities;
using Sentinel.Domain.Enums;

namespace Sentinel.Application.Services;

public class UserService : IUserService
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly RoleManager<IdentityRole<Guid>> _roleManager;
    private readonly ILogger<UserService> _logger;

    public UserService(
        UserManager<ApplicationUser> userManager,
        RoleManager<IdentityRole<Guid>> roleManager,
        ILogger<UserService> logger)
    {
        _userManager = userManager;
        _roleManager = roleManager;
        _logger = logger;
    }

    public async Task<PagedResult<UserSummaryDto>> GetUsersAsync(int pageNumber = 1, int pageSize = 20, string? searchTerm = null)
    {
        pageNumber = Math.Max(1, pageNumber);
        pageSize = Math.Clamp(pageSize, 1, 100);

        var query = _userManager.Users.AsNoTracking();

        if (!string.IsNullOrWhiteSpace(searchTerm))
        {
            var term = searchTerm.Trim().ToLower();
            query = query.Where(u => 
                (u.Email != null && u.Email.ToLower().Contains(term)) ||
                (u.FullName != null && u.FullName.ToLower().Contains(term)));
        }

        var totalCount = await query.CountAsync();
        var users = await query
            .OrderByDescending(u => u.CreatedAt)
            .Skip((pageNumber - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync();

        var summaries = new List<UserSummaryDto>();
        foreach (var user in users)
        {
            var roles = await _userManager.GetRolesAsync(user);
            var isLocked = user.LockoutEnd != null && user.LockoutEnd > DateTimeOffset.UtcNow;

            summaries.Add(new UserSummaryDto
            {
                Id = user.Id,
                Email = user.Email ?? string.Empty,
                FullName = user.FullName,
                Roles = roles,
                EmailConfirmed = user.EmailConfirmed,
                TwoFactorEnabled = user.TwoFactorEnabled,
                IsLockedOut = isLocked,
                LockoutEnd = user.LockoutEnd,
                CreatedAt = user.CreatedAt
            });
        }

        return new PagedResult<UserSummaryDto>(summaries, totalCount, pageNumber, pageSize);
    }

    public async Task<Result<UserSummaryDto>> GetUserByIdAsync(Guid id)
    {
        var user = await _userManager.FindByIdAsync(id.ToString());
        if (user == null)
        {
            return Result<UserSummaryDto>.Failure("User not found.");
        }

        var roles = await _userManager.GetRolesAsync(user);
        var isLocked = user.LockoutEnd != null && user.LockoutEnd > DateTimeOffset.UtcNow;

        var dto = new UserSummaryDto
        {
            Id = user.Id,
            Email = user.Email ?? string.Empty,
            FullName = user.FullName,
            Roles = roles,
            EmailConfirmed = user.EmailConfirmed,
            TwoFactorEnabled = user.TwoFactorEnabled,
            IsLockedOut = isLocked,
            LockoutEnd = user.LockoutEnd,
            CreatedAt = user.CreatedAt
        };

        return Result<UserSummaryDto>.Success(dto);
    }

    public async Task<Result> UpdateUserRolesAsync(Guid id, IEnumerable<string> roles)
    {
        var user = await _userManager.FindByIdAsync(id.ToString());
        if (user == null)
        {
            return Result.Failure("User not found.");
        }

        var distinctRoles = roles.Distinct().ToList();

        // Validate that all supplied roles actually exist
        foreach (var role in distinctRoles)
        {
            if (!await _roleManager.RoleExistsAsync(role))
            {
                return Result.Failure($"Role '{role}' does not exist in the system.");
            }
        }

        var currentRoles = await _userManager.GetRolesAsync(user);
        var removeResult = await _userManager.RemoveFromRolesAsync(user, currentRoles);
        if (!removeResult.Succeeded)
        {
            return Result.Failure("Failed to clear existing user roles.");
        }

        var addResult = await _userManager.AddToRolesAsync(user, distinctRoles);
        if (!addResult.Succeeded)
        {
            return Result.Failure("Failed to assign new roles to user.");
        }

        // Invalidate security stamp to force token refresh with updated roles
        await _userManager.UpdateSecurityStampAsync(user);

        _logger.LogInformation("Roles updated for User {UserId}: [{Roles}]", user.Id, string.Join(", ", distinctRoles));
        return Result.Success();
    }

    public async Task<Result> LockUserAsync(Guid id, int lockoutDays)
    {
        var user = await _userManager.FindByIdAsync(id.ToString());
        if (user == null)
        {
            return Result.Failure("User not found.");
        }

        var lockoutEnd = DateTimeOffset.UtcNow.AddDays(Math.Max(1, lockoutDays));
        var result = await _userManager.SetLockoutEndDateAsync(user, lockoutEnd);

        if (!result.Succeeded)
        {
            return Result.Failure("Failed to set user lockout.");
        }

        // Invalidate current sessions immediately
        await _userManager.UpdateSecurityStampAsync(user);

        _logger.LogWarning("Admin manually locked account {UserId} until {LockoutEnd}", user.Id, lockoutEnd);
        return Result.Success();
    }

    public async Task<Result> UnlockUserAsync(Guid id)
    {
        var user = await _userManager.FindByIdAsync(id.ToString());
        if (user == null)
        {
            return Result.Failure("User not found.");
        }

        var result = await _userManager.SetLockoutEndDateAsync(user, null);
        if (!result.Succeeded)
        {
            return Result.Failure("Failed to unlock user.");
        }

        await _userManager.ResetAccessFailedCountAsync(user);

        _logger.LogInformation("Admin unlocked account {UserId}", user.Id);
        return Result.Success();
    }
}
