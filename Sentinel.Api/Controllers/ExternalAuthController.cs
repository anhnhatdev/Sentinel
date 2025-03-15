using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Google;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Sentinel.Application.DTOs.Auth;
using Sentinel.Application.Interfaces;

namespace Sentinel.Api.Controllers;

[ApiController]
[Route("api/external-auth")]
public class ExternalAuthController : ControllerBase
{
    private readonly IExternalAuthService _externalAuthService;
    private readonly ILogger<ExternalAuthController> _logger;

    public ExternalAuthController(IExternalAuthService externalAuthService, ILogger<ExternalAuthController> logger)
    {
        _externalAuthService = externalAuthService;
        _logger = logger;
    }

    /// <summary>
    /// Initiate Google OAuth redirect challenge
    /// </summary>
    [HttpGet("google-login")]
    [AllowAnonymous]
    public IActionResult GoogleLogin([FromQuery] string? returnUrl = null)
    {
        var redirectUrl = Url.Action(nameof(GoogleCallback), "ExternalAuth", new { returnUrl });
        var properties = new AuthenticationProperties { RedirectUri = redirectUrl };
        return Challenge(properties, GoogleDefaults.AuthenticationScheme);
    }

    /// <summary>
    /// Handle Google OAuth callback redirect
    /// </summary>
    [HttpGet("google-callback")]
    [AllowAnonymous]
    [ProducesResponseType(typeof(AuthResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> GoogleCallback([FromQuery] string? returnUrl = null)
    {
        var authenticateResult = await HttpContext.AuthenticateAsync(GoogleDefaults.AuthenticationScheme);
        if (!authenticateResult.Succeeded || authenticateResult.Principal == null)
        {
            _logger.LogWarning("Google authentication challenge failed or was cancelled.");
            return BadRequest(new { message = "Google authentication failed or was cancelled." });
        }

        var originIp = HttpContext.Connection.RemoteIpAddress?.ToString();
        var result = await _externalAuthService.HandleExternalLoginAsync(authenticateResult.Principal, "Google", originIp);

        if (result.IsFailure)
        {
            return BadRequest(new { message = result.ErrorMessage });
        }

        if (!string.IsNullOrWhiteSpace(returnUrl) && Uri.IsWellFormedUriString(returnUrl, UriKind.RelativeOrAbsolute))
        {
            // If redirect URL requested, attach token param or redirect
            return Redirect($"{returnUrl}?access_token={result.Value?.AccessToken}&refresh_token={result.Value?.RefreshToken}");
        }

        return Ok(result.Value);
    }
}
