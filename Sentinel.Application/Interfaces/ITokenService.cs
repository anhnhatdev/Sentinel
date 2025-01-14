using System.Security.Claims;
using Sentinel.Domain.Entities;

namespace Sentinel.Application.Interfaces;

public interface ITokenService
{
    Task<(string Token, int ExpiresInSeconds)> GenerateAccessTokenAsync(ApplicationUser user, IEnumerable<string> roles);
    string GenerateTempMfaToken(ApplicationUser user);
    Guid? ValidateTempMfaToken(string tempToken);
    string GenerateRefreshToken();
    string HashToken(string token);
    ClaimsPrincipal? GetPrincipalFromToken(string token, bool validateLifetime = false);
}
