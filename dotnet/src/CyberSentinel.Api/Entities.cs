using CyberSentinel.Core;
using Microsoft.EntityFrameworkCore;

namespace CyberSentinel.Api;

/// <summary>EF persistence for the Phase-1 tables (subset of sql/postgres_schema.sql;
/// server-mode PostgreSQL swaps the provider + migrations, same entities).</summary>
public sealed class AssetEntity
{
    public Guid Id { get; set; }
    public string Name { get; set; } = "";
    public string Type { get; set; } = "server";
    public string Owner { get; set; } = "";
    public string Description { get; set; } = "";
    public string Environment { get; set; } = "production";
    public string Classification { get; set; } = "internal";
    public string RiskLevel { get; set; } = "unknown";
    public string DiscoverySource { get; set; } = "manual";
    public string CreatedBy { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public Asset ToDto() => new(Id, Name, Type, Owner, Description, Environment,
        Classification, RiskLevel, DiscoverySource, CreatedBy, CreatedAt);
}

public sealed class FindingEntity
{
    public Guid Id { get; set; }
    public Guid ScanId { get; set; }
    public Guid? AssetId { get; set; }
    public Guid? UploadId { get; set; }
    public string Title { get; set; } = "";
    public string Severity { get; set; } = "info";
    public string Category { get; set; } = "";
    public string Description { get; set; } = "";
    public string Evidence { get; set; } = "";
    public string FilePath { get; set; } = "";
    public int? Line { get; set; }
    public string Cwe { get; set; } = "";
    public string Owasp { get; set; } = "";
    public string Mitre { get; set; } = "";
    public double? Cvss { get; set; }
    public string Remediation { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public Finding ToDto() => new(Id, ScanId, AssetId, UploadId, Title,
        Enum.TryParse<global::CyberSentinel.Core.Severity>(Severity, true, out var s) ? s : global::CyberSentinel.Core.Severity.Info,
        Category, Description, Evidence, FilePath, Line, Cwe, Owasp, Mitre, Cvss, Remediation, CreatedAt);
}

public sealed class AppDb : DbContext
{
    public AppDb(DbContextOptions<AppDb> options) : base(options) { }
    public DbSet<AssetEntity> Assets => Set<AssetEntity>();
    public DbSet<FindingEntity> Findings => Set<FindingEntity>();
}
