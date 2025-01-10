using FluentAssertions;
using Sentinel.Domain.Entities;
using Xunit;

namespace Sentinel.Tests.UnitTests.Domain;

public class EntityTests
{
    [Fact]
    public void RefreshToken_WhenNotExpiredAndNotRevoked_ShouldBeActive()
    {
        var token = new RefreshToken
        {
            ExpiresAt = DateTime.UtcNow.AddDays(7),
            RevokedAt = null
        };

        token.IsActive.Should().BeTrue();
        token.IsExpired.Should().BeFalse();
        token.IsRevoked.Should().BeFalse();
    }

    [Fact]
    public void RefreshToken_WhenExpired_ShouldNotBeActive()
    {
        var token = new RefreshToken
        {
            ExpiresAt = DateTime.UtcNow.AddMinutes(-5),
            RevokedAt = null
        };

        token.IsActive.Should().BeFalse();
        token.IsExpired.Should().BeTrue();
    }

    [Fact]
    public void RefreshToken_WhenRevoked_ShouldNotBeActive()
    {
        var token = new RefreshToken
        {
            ExpiresAt = DateTime.UtcNow.AddDays(7),
            RevokedAt = DateTime.UtcNow
        };

        token.IsActive.Should().BeFalse();
        token.IsRevoked.Should().BeTrue();
    }

    [Fact]
    public void MfaRecoveryCode_WhenUsedAtIsNull_ShouldNotBeUsed()
    {
        var code = new MfaRecoveryCode
        {
            UsedAt = null
        };

        code.IsUsed.Should().BeFalse();
    }

    [Fact]
    public void MfaRecoveryCode_WhenUsedAtIsSet_ShouldBeUsed()
    {
        var code = new MfaRecoveryCode
        {
            UsedAt = DateTime.UtcNow
        };

        code.IsUsed.Should().BeTrue();
    }
}
