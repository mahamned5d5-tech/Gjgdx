using CyberSentinel.Api;
using CyberSentinel.Core;
using Microsoft.EntityFrameworkCore;

// CyberSentinel API (.NET 10 port, Phase-1 slice).
//
// Implemented for real here: health, tool status, and EF Core/SQLite-backed
// Assets + Findings endpoints used by the WPF shell.
// Contract reference + full behaviour (auth, uploads, scanners, SIEM,
// copilot, reports) lives in the tested Python core (../../cyber_sentinel/)
// and is ported endpoint-by-endpoint against its tests. Authentication and
// scan execution are NOT yet ported in this host — see ../README.md port
// checklist. Do not expose this scaffold build beyond localhost.
var builder = WebApplication.CreateBuilder(args);

var conn = builder.Configuration.GetConnectionString("Default")
           ?? "Data Source=cybersentinel.db";
builder.Services.AddDbContext<AppDb>(o => o.UseSqlite(conn));
builder.Services.AddHealthChecks();
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p
    .AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod())); // local dev shell only; tighten for server mode

var app = builder.Build();
app.UseCors();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDb>();
    db.Database.EnsureCreated();
}

app.MapHealthChecks("/health");
app.MapGet("/healthz", () => Results.Ok(new { status = "ok", product = "CyberSentinel Enterprise Ultimate", codename = "PROJECT PHANTOM SENTINEL" }));

app.MapGet("/api/tools", () => new Dictionary<string, bool>
{
    // Reported honestly at runtime by the ported engine (see Python tools_status()).
    ["semgrep"] = false, ["gitleaks"] = false, ["trivy"] = false,
    ["nmap"] = false, ["nuclei"] = false, ["yara"] = false,
}).WithName("ToolsStatus");

app.MapGet("/api/assets", async (AppDb db, CancellationToken ct) =>
    Results.Ok(await db.Assets.AsNoTracking().OrderByDescending(a => a.CreatedAt)
        .Select(a => a.ToDto()).ToListAsync(ct)));

app.MapPost("/api/assets", async (AppDb db, AssetInput input, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(input.Name))
        return Results.BadRequest(new { error = "name is required" });
    var e = new AssetEntity
    {
        Id = Guid.NewGuid(), Name = input.Name.Trim(), Type = input.Type ?? "server",
        Owner = input.Owner ?? "", Description = input.Description ?? "",
        Environment = input.Environment ?? "production", Classification = input.Classification ?? "internal",
        RiskLevel = input.RiskLevel ?? "unknown", DiscoverySource = "dotnet-api",
        CreatedBy = input.CreatedBy ?? "desktop", CreatedAt = DateTimeOffset.UtcNow,
    };
    db.Assets.Add(e);
    await db.SaveChangesAsync(ct);
    return Results.Created($"/api/assets/{e.Id}", e.ToDto());
});

app.MapGet("/api/findings", async (AppDb db, string? severity, CancellationToken ct) =>
{
    var q = db.Findings.AsNoTracking().AsQueryable();
    if (!string.IsNullOrWhiteSpace(severity))
        q = q.Where(f => f.Severity == severity.ToLowerInvariant());
    var rows = await q.OrderByDescending(f => f.CreatedAt).Take(500).ToListAsync(ct);
    return Results.Ok(rows.Select(f => f.ToDto()).ToList());
});

app.Run();

public sealed record AssetInput(string? Name, string? Type, string? Owner, string? Description,
    string? Environment, string? Classification, string? RiskLevel, string? CreatedBy);
