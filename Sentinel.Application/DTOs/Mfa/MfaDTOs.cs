using System.ComponentModel.DataAnnotations;

namespace Sentinel.Application.DTOs.Mfa;

public class MfaEnrollResponse
{
    public string SecretKey { get; set; } = string.Empty;
    public string QrCodeUri { get; set; } = string.Empty;
    public string QrCodeBase64Png { get; set; } = string.Empty;
    public string ManualEntryKey { get; set; } = string.Empty;
}

public class VerifyMfaEnrollRequest
{
    [Required]
    [StringLength(6, MinimumLength = 6, ErrorMessage = "TOTP code must be 6 digits.")]
    public string Code { get; set; } = string.Empty;
}

public class VerifyMfaLoginRequest
{
    [Required]
    public string TempToken { get; set; } = string.Empty;

    public string? Code { get; set; }

    public string? RecoveryCode { get; set; }
}

public class DisableMfaRequest
{
    [Required]
    public string CodeOrPassword { get; set; } = string.Empty;
}

public class RecoveryCodesResponse
{
    public IReadOnlyList<string> RecoveryCodes { get; set; } = Array.Empty<string>();
}
