using System.Security.Claims;
using Sentinel.Application.DTOs.Auth;
using Sentinel.Domain.Common;

namespace Sentinel.Application.Interfaces;

public interface IExternalAuthService
{
    Task<Result<AuthResponse>> HandleExternalLoginAsync(ClaimsPrincipal principal, string provider, string? originIp = null);
}
