# CyberSentinel .NET 10 solution (Windows build)

Brand: **PROJECT PHANTOM SENTINEL** — icon/splash from `../assets/`
(regenerate: `python3 ../tools/make_assets.py`).

> Build evidence is recorded in `../docs/TEST_RESULTS.md` /
> `../docs/DEVELOPMENT_STATUS.md`. If no green Windows build log exists yet,
> treat this solution as **source pending verification** — the tested runtime
> today is the Python core in `../cyber_sentinel/`. CI:
> `../.github/workflows/windows-release.yml` (windows-latest).

## Build (Windows, .NET 10 SDK)

```powershell
cd dotnet
dotnet restore CyberSentinel.sln
dotnet build CyberSentinel.sln -c Release
dotnet run --project src\CyberSentinel.Api       # API: /health, /api/assets, /api/findings
dotnet run --project src\CyberSentinel.Desktop   # WPF shell (Settings sets the API URL)
dotnet publish src\CyberSentinel.Desktop\CyberSentinel.Desktop.csproj `
  -c Release -r win-x64 --self-contained true -o ..\releases\publish
```

## Projects

- `src/CyberSentinel.Core` — shared DTOs/enums mirroring the DB/API contracts.
- `src/CyberSentinel.Api` — ASP.NET Core minimal API with EF Core/SQLite:
  health, tools, assets (GET/POST) and findings (GET) persisted for real.
  Auth, uploads/scanners, SIEM, copilot and reports are ported
  endpoint-by-endpoint from the tested Python core (see port checklist) —
  **do not expose this scaffold API beyond localhost until auth lands**.
- `src/CyberSentinel.Desktop` — WPF + MVVM (`CommunityToolkit.Mvvm`):
  branded header, functional navigation panels (Dashboard / Assets /
  Findings / Settings / About), API-backed Refresh with honest error
  status, application icon + splash screen from `../assets/`.
  WebView2/Three.js hosting is a later step (package deliberately omitted
  for now to keep restore reliable).

## Port checklist (remaining Phase-1→Windows work)

1. JWT/Identity auth + RBAC policies matching the Python contract.
2. Uploads endpoint + ported scanners (keep passive/scope gates).
3. Background scan workers + SignalR progress; SIEM endpoints.
4. Reports (JSON/CSV/HTML) + SBOM endpoint parity with Python tests.
5. WebView2 dashboard host + Three.js threat map (observed events only).
6. Installer: `../installers/CyberSentinel.iss` (Inno Setup) or portable ZIP.
