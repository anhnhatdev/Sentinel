using Sentinel.Application.DTOs.Auth;
using Sentinel.Domain.Common;

namespace Sentinel.Application.Interfaces;

public interface IAuthService
{
    Task<Result<string>> RegisterAsync(RegisterRequest request, string? originIp = null, string? clientBaseUrl = null);
    Task<Result<AuthResponse>> LoginAsync(LoginRequest request, string? originIp = null);
    Task<Result<AuthResponse>> RefreshTokenAsync(string refreshToken, string? originIp = null);
    Task<Result> RevokeTokenAsync(string refreshToken, string? originIp = null);
    Task<Result> RevokeAllSessionsAsync(Guid userId);
    Task<Result> ConfirmEmailAsync(Guid userId, string token);
    Task<Result> ForgotPasswordAsync(string email, string? clientBaseUrl = null);
    Task<Result> ResetPasswordAsync(ResetPasswordRequest request);
}
