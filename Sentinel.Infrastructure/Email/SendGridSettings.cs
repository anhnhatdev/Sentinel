namespace Sentinel.Infrastructure.Email;

public class SendGridSettings
{
    public const string SectionName = "SendGrid";

    public string ApiKey { get; set; } = string.Empty;
    public string FromEmail { get; set; } = "no-reply@sentinel.local";
    public string FromName { get; set; } = "Sentinel Security";
    public string ClientBaseUrl { get; set; } = "http://localhost:5000";
}
