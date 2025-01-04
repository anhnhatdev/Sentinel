namespace Sentinel.Domain.Entities;

public class MfaRecoveryCode
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public string CodeHash { get; set; } = string.Empty;
    public DateTime? UsedAt { get; set; }

    public bool IsUsed => UsedAt != null;

    // Navigation property
    public ApplicationUser User { get; set; } = null!;
}
