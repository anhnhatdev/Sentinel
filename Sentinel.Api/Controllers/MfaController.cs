using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Sentinel.Application.DTOs.Auth;
using Sentinel.Application.DTOs.Mfa;
using Sentinel.Application.Interfaces;

namespace Sentinel.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class MfaController : ControllerBase
{
    private readonly IMfaService _mfaService;
    private readonly ILogger<MfaController> _logger;

    public MfaController(IMfaService mfaService, ILogger<MfaController> logger)
    {
        _mfaService = mfaService;
        _logger = logger;
    }

    /// <summary>
    /// Initiate MFA enrollment, returns TOTP secret key and QR code image
    /// </summary>
    [HttpPost("enroll")]
    [Authorize]
    [ProducesResponseType(typeof(MfaEnrollResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> Enroll()
    {
        var userId = GetCurrentUserId();
        if (userId == null) return Unauthorized(new { message = "Unauthorized." });

        var result = await _mfaService.EnrollMfaAsync(userId.Value);
        if (result.IsFailure)
        {
            return BadRequest(new { message = result.ErrorMessage });
        }

        return Ok(result.Value);
    }

    /// <summary>
    /// Verify initial TOTP code to activate MFA on user account
    /// </summary>
    [HttpPost("verify-enroll")]
    [Authorize]
    [ProducesResponseType(typeof(RecoveryCodesResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> VerifyEnroll([FromBody] VerifyMfaEnrollRequest request)
    {
        var userId = GetCurrentUserId();
        if (userId == null) return Unauthorized(new { message = "Unauthorized." });

        var result = await _mfaService.VerifyEnrollAsync(userId.Value, request.Code);
        if (result.IsFailure)
        {
            return BadRequest(new { message = result.ErrorMessage });
        }

        return Ok(result.Value);
    }

    /// <summary>
    /// Authenticate MFA challenge using temporary login token and 6-digit OTP or backup recovery code
    /// </summary>
    [HttpPost("verify-login")]
    [AllowAnonymous]
    [ProducesResponseType(typeof(AuthResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> VerifyLogin([FromBody] VerifyMfaLoginRequest request)
    {
        var originIp = HttpContext.Connection.RemoteIpAddress?.ToString();
        var result = await _mfaService.VerifyLoginAsync(request, originIp);

        if (result.IsFailure)
        {
            return Unauthorized(new { message = result.ErrorMessage });
        }

        return Ok(result.Value);
    }

    /// <summary>
    /// Disable MFA for the current user
    /// </summary>
    [HttpPost("disable")]
    [Authorize]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> Disable([FromBody] DisableMfaRequest request)
    {
        var userId = GetCurrentUserId();
        if (userId == null) return Unauthorized(new { message = "Unauthorized." });

        var result = await _mfaService.DisableMfaAsync(userId.Value, request.CodeOrPassword);
        if (result.IsFailure)
        {
            return BadRequest(new { message = result.ErrorMessage });
        }

        return Ok(new { message = "MFA has been successfully disabled." });
    }

    /// <summary>
    /// Regenerate emergency backup recovery codes
    /// </summary>
    [HttpGet("recovery-codes")]
    [Authorize]
    [ProducesResponseType(typeof(RecoveryCodesResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> GetRecoveryCodes()
    {
        var userId = GetCurrentUserId();
        if (userId == null) return Unauthorized(new { message = "Unauthorized." });

        var result = await _mfaService.RegenerateRecoveryCodesAsync(userId.Value);
        if (result.IsFailure)
        {
            return BadRequest(new { message = result.ErrorMessage });
        }

        return Ok(result.Value);
    }

    private Guid? GetCurrentUserId()
    {
        var sub = User.FindFirst(ClaimTypes.NameIdentifier)?.Value
                  ?? User.FindFirst("sub")?.Value;

        if (Guid.TryParse(sub, out var id))
        {
            return id;
        }

        return null;
    }
}
