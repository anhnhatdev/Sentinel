using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using FluentAssertions;
using Microsoft.Extensions.Options;
using Sentinel.Domain.Entities;
using Sentinel.Infrastructure.Auth;
using Xunit;

namespace Sentinel.Tests.UnitTests.Services;

public class TokenServiceTests
{
    private readonly TokenService _tokenService;
    private readonly JwtSettings _jwtSettings;

    public TokenServiceTests()
    {
        _jwtSettings = new JwtSettings
        {
            SecretKey = "TestSecretKeyForTestingJwtTokens_MustBeAtLeast256BitsLong!",
            Issuer = "TestIssuer",
            Audience = "TestAudience",
            AccessTokenMinutes = 15,
            RefreshTokenDays = 30,
            TempTokenMinutes = 2
        };

        var options = Options.Create(_jwtSettings);
        _tokenService = new TokenService(options);
    }

    [Fact]
    public async Task GenerateAccessTokenAsync_ShouldContainExpectedClaims()
    {
        var user = new ApplicationUser
        {
            Id = Guid.NewGuid(),
            Email = "tester@example.com",
            FullName = "Jane Doe",
            SecurityStamp = Guid.NewGuid().ToString()
        };
        var roles = new List<string> { "User", "Manager" };

        var (tokenString, expiresIn) = await _tokenService.GenerateAccessTokenAsync(user, roles);

        tokenString.Should().NotBeNullOrWhiteSpace();
        expiresIn.Should().Be(15 * 60);

        var principal = _tokenService.GetPrincipalFromToken(tokenString, validateLifetime: true);
        principal.Should().NotBeNull();

        var sub = principal!.FindFirst(ClaimTypes.NameIdentifier)?.Value 
                  ?? principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;
        var email = principal.FindFirst(ClaimTypes.Email)?.Value 
                    ?? principal.FindFirst(JwtRegisteredClaimNames.Email)?.Value;
        var stamp = principal.FindFirst("security_stamp")?.Value;
        var rolesInToken = principal.FindAll(ClaimTypes.Role).Select(c => c.Value).ToList();

        sub.Should().Be(user.Id.ToString());
        email.Should().Be(user.Email);
        stamp.Should().Be(user.SecurityStamp);
        rolesInToken.Should().Contain(new[] { "User", "Manager" });
    }

    [Fact]
    public void GenerateTempMfaToken_ShouldBeValidAndExtractUserId()
    {
        var user = new ApplicationUser
        {
            Id = Guid.NewGuid(),
            Email = "mfa-user@example.com"
        };

        var tempToken = _tokenService.GenerateTempMfaToken(user);
        var extractedId = _tokenService.ValidateTempMfaToken(tempToken);

        extractedId.Should().Be(user.Id);
    }

    [Fact]
    public void HashToken_ShouldProduceConsistentSha256LowerHex()
    {
        var token = "sample-secure-refresh-token-12345";

        var hash1 = _tokenService.HashToken(token);
        var hash2 = _tokenService.HashToken(token);

        hash1.Should().Be(hash2);
        hash1.Length.Should().Be(64); // 256 bits = 64 hex characters
    }
}
