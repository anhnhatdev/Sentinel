using Sentinel.Application.DTOs.Auth;
using Sentinel.Domain.Common;

namespace Sentinel.Application.Interfaces;

public interface IAuthService
{
    Task<Result<string>> RegisterAsync(RegisterRequest request, string? originIp = null);
    Task<Result<AuthResponse>> LoginAsync(LoginRequest request, string? originIp = null);
    Task<Result<AuthResponse>> RefreshTokenAsync(string refreshToken, string? originIp = null);
    Task<Result> RevokeTokenAsync(string refreshToken, string? originIp = null);
    Task<Result> RevokeAllSessionsAsync(Guid userId);
}
