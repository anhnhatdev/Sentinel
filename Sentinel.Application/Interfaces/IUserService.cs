using Sentinel.Application.DTOs.Users;
using Sentinel.Domain.Common;

namespace Sentinel.Application.Interfaces;

public interface IUserService
{
    Task<PagedResult<UserSummaryDto>> GetUsersAsync(int pageNumber = 1, int pageSize = 20, string? searchTerm = null);
    Task<Result<UserSummaryDto>> GetUserByIdAsync(Guid id);
    Task<Result> UpdateUserRolesAsync(Guid id, IEnumerable<string> roles);
    Task<Result> LockUserAsync(Guid id, int lockoutDays);
    Task<Result> UnlockUserAsync(Guid id);
}
