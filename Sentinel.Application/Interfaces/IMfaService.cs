using Sentinel.Application.DTOs.Auth;
using Sentinel.Application.DTOs.Mfa;
using Sentinel.Domain.Common;

namespace Sentinel.Application.Interfaces;

public interface IMfaService
{
    Task<Result<MfaEnrollResponse>> EnrollMfaAsync(Guid userId);
    Task<Result<RecoveryCodesResponse>> VerifyEnrollAsync(Guid userId, string code);
    Task<Result<AuthResponse>> VerifyLoginAsync(VerifyMfaLoginRequest request, string? originIp = null);
    Task<Result> DisableMfaAsync(Guid userId, string codeOrPassword);
    Task<Result<RecoveryCodesResponse>> RegenerateRecoveryCodesAsync(Guid userId);
}
