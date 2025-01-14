namespace Sentinel.Infrastructure.Auth;

public class JwtSettings
{
    public const string SectionName = "Jwt";

    public string SecretKey { get; set; } = "SentinelSecurityMasterKey_SuperSecret_256BitsMinimumKeyForJwtSigning!";
    public string Issuer { get; set; } = "Sentinel";
    public string Audience { get; set; } = "SentinelClient";
    public int AccessTokenMinutes { get; set; } = 15;
    public int RefreshTokenDays { get; set; } = 30;
    public int TempTokenMinutes { get; set; } = 2;
}
