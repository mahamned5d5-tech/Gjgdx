namespace CyberSentinel.Core;

/// <summary>Severity scale shared with the Python core / DB contract.</summary>
public enum Severity { Info, Low, Medium, High, Critical }

public enum ScanStatus { Queued, Running, Completed, Failed, Cancelled }

/// <summary>Mirrors the `assets` table (see sql/postgres_schema.sql).</summary>
public sealed record Asset(
    Guid Id, string Name, string Type, string Owner, string Description,
    string Environment, string Classification, string RiskLevel,
    string DiscoverySource, string CreatedBy, DateTimeOffset CreatedAt);

/// <summary>Mirrors an uploaded, untrusted file. Uploads are never executed.</summary>
public sealed record Upload(Guid Id, Guid? AssetId, string Filename, string StoredName,
    string Sha256, long Size, string Mime, string Kind, string CreatedBy, DateTimeOffset CreatedAt);

/// <summary>Mirrors the `scan_jobs` table.</summary>
public sealed record ScanJob(
    Guid Id, Guid? AssetId, Guid? UploadId, string Type, string Target,
    ScanStatus Status, string ConfigJson, string Error, string CreatedBy,
    DateTimeOffset CreatedAt, DateTimeOffset? StartedAt, DateTimeOffset? EndedAt);

/// <summary>
/// One evidence-based finding. `Evidence` must be a real snippet/trace from the
/// analysed artifact — never invented (spec §44).
/// </summary>
public sealed record Finding(
    Guid Id, Guid ScanId, Guid? AssetId, Guid? UploadId, string Title, Severity Severity,
    string Category, string Description, string Evidence, string FilePath, int? Line,
    string Cwe, string Owasp, string Mitre, double? Cvss, string Remediation,
    DateTimeOffset CreatedAt);

/// <summary>
/// Normalized SIEM event. Threat-map coordinates must come from a real source;
/// absent geo data stays null — locations are never invented (spec §31).
/// </summary>
public sealed record SecurityEvent(
    Guid Id, string Source, string EventType, string Severity, string Host,
    string Message, string FieldsJson, string CreatedBy, DateTimeOffset CreatedAt,
    double? Latitude = null, double? Longitude = null, bool Simulated = false);
