using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Sentinel.Domain.Entities;

namespace Sentinel.Infrastructure.Persistence;

public class AppDbContext : IdentityDbContext<ApplicationUser, IdentityRole<Guid>, Guid>
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options)
    {
    }

    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();
    public DbSet<MfaRecoveryCode> MfaRecoveryCodes => Set<MfaRecoveryCode>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        // ApplicationUser configuration
        builder.Entity<ApplicationUser>(b =>
        {
            b.Property(u => u.FullName).HasMaxLength(150);
            b.Property(u => u.MfaSecretKey).HasMaxLength(500);
            b.Property(u => u.CreatedAt).HasDefaultValueSql("GETUTCDATE()");

            b.HasMany(u => u.RefreshTokens)
                .WithOne(t => t.User)
                .HasForeignKey(t => t.UserId)
                .OnDelete(DeleteBehavior.Cascade);

            b.HasMany(u => u.MfaRecoveryCodes)
                .WithOne(c => c.User)
                .HasForeignKey(c => c.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // RefreshToken configuration
        builder.Entity<RefreshToken>(b =>
        {
            b.ToTable("RefreshTokens");
            b.HasKey(t => t.Id);

            b.Property(t => t.TokenHash)
                .IsRequired()
                .HasMaxLength(128);

            b.Property(t => t.ReplacedByTokenHash)
                .HasMaxLength(128);

            b.Property(t => t.CreatedByIp)
                .HasMaxLength(64);

            b.Property(t => t.CreatedAt)
                .HasDefaultValueSql("GETUTCDATE()");

            b.HasIndex(t => t.TokenHash)
                .IsUnique();

            b.HasIndex(t => t.UserId);
        });

        // MfaRecoveryCode configuration
        builder.Entity<MfaRecoveryCode>(b =>
        {
            b.ToTable("MfaRecoveryCodes");
            b.HasKey(c => c.Id);

            b.Property(c => c.CodeHash)
                .IsRequired()
                .HasMaxLength(128);

            b.HasIndex(c => c.UserId);
        });
    }
}
