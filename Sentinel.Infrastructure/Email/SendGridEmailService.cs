using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SendGrid;
using SendGrid.Helpers.Mail;
using Sentinel.Application.Interfaces;

namespace Sentinel.Infrastructure.Email;

public class SendGridEmailService : IEmailService
{
    private readonly SendGridSettings _settings;
    private readonly ILogger<SendGridEmailService> _logger;

    public SendGridEmailService(IOptions<SendGridSettings> options, ILogger<SendGridEmailService> logger)
    {
        _settings = options.Value;
        _logger = logger;
    }

    public async Task SendEmailConfirmationAsync(string toEmail, string confirmationLink)
    {
        var subject = "Verify your Sentinel Account";
        var htmlContent = $@"
            <div style='font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;'>
                <h2>Welcome to Sentinel</h2>
                <p>Please confirm your email address by clicking the link below:</p>
                <p><a href='{confirmationLink}' style='display:inline-block; padding:10px 20px; background-color:#2563eb; color:#ffffff; text-decoration:none; border-radius:5px;'>Confirm Email Address</a></p>
                <p>If you did not create an account, you can safely ignore this email.</p>
                <hr style='border:none; border-top:1px solid #e5e7eb; margin: 20px 0;'/>
                <small style='color:#6b7280;'>Link: {confirmationLink}</small>
            </div>";

        await SendEmailAsync(toEmail, subject, htmlContent);
    }

    public async Task SendPasswordResetAsync(string toEmail, string resetLink)
    {
        var subject = "Reset your Sentinel Password";
        var htmlContent = $@"
            <div style='font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;'>
                <h2>Password Reset Request</h2>
                <p>We received a request to reset the password for your account.</p>
                <p><a href='{resetLink}' style='display:inline-block; padding:10px 20px; background-color:#dc2626; color:#ffffff; text-decoration:none; border-radius:5px;'>Reset Password</a></p>
                <p>This link is valid for a limited time. If you did not request a password reset, please secure your account immediately.</p>
                <hr style='border:none; border-top:1px solid #e5e7eb; margin: 20px 0;'/>
                <small style='color:#6b7280;'>Link: {resetLink}</small>
            </div>";

        await SendEmailAsync(toEmail, subject, htmlContent);
    }

    private async Task SendEmailAsync(string toEmail, string subject, string htmlContent)
    {
        if (string.IsNullOrWhiteSpace(_settings.ApiKey))
        {
            _logger.LogInformation(
                "SendGrid API key not provided. [DEV MODE SIMULATION]\nTo: {ToEmail}\nSubject: {Subject}\nContent: {HtmlContent}",
                toEmail, subject, htmlContent);
            return;
        }

        try
        {
            var client = new SendGridClient(_settings.ApiKey);
            var from = new EmailAddress(_settings.FromEmail, _settings.FromName);
            var to = new EmailAddress(toEmail);
            var msg = MailHelper.CreateSingleEmail(from, to, subject, null, htmlContent);

            var response = await client.SendEmailAsync(msg);
            if ((int)response.StatusCode >= 400)
            {
                var body = await response.Body.ReadAsStringAsync();
                _logger.LogError("Failed to send email via SendGrid: {StatusCode} - {Body}", response.StatusCode, body);
            }
            else
            {
                _logger.LogInformation("Email sent successfully to {ToEmail} with Subject '{Subject}'", toEmail, subject);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Exception while sending email to {ToEmail}", toEmail);
        }
    }
}
