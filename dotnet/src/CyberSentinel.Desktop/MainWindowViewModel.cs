using System.Collections.ObjectModel;
using System.Net.Http;
using System.Net.Http.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using CyberSentinel.Core;

namespace CyberSentinel.Desktop;

/// <summary>
/// WPF shell view-model. Navigation switches real panels (Dashboard, Assets,
/// Findings, Settings, About); Refresh loads Assets/Findings from the API.
/// Failures are reported in <see cref="Status"/> — nothing is fabricated.
/// </summary>
public partial class MainWindowViewModel : ObservableObject
{
    private readonly HttpClient _http = new();

    [ObservableProperty] private string _apiBaseUrl = "http://127.0.0.1:8000";
    [ObservableProperty] private string _status = "Not connected yet. Press Refresh after starting the API.";
    [ObservableProperty] private string _section = "Dashboard";

    public bool IsDashboardVisible => Section == "Dashboard";
    public bool IsAssetsVisible => Section == "Assets";
    public bool IsFindingsVisible => Section == "Findings";
    public bool IsSettingsVisible => Section == "Settings";
    public bool IsAboutVisible => Section == "About";

    public ObservableCollection<Asset> Assets { get; } = [];
    public ObservableCollection<Finding> Findings { get; } = [];

    public string AboutText =>
        "CyberSentinel Enterprise Ultimate v0.2.0-phantom\n" +
        "Codename: PROJECT PHANTOM SENTINEL\n" +
        "Next-generation AI-powered cybersecurity operations platform.\n" +
        "Findings are evidence-based; passive/authorized assessment only.";

    [RelayCommand]
    private void Navigate(string? section)
    {
        if (string.IsNullOrWhiteSpace(section)) return;
        Section = section;
        OnPropertyChanged(nameof(IsDashboardVisible));
        OnPropertyChanged(nameof(IsAssetsVisible));
        OnPropertyChanged(nameof(IsFindingsVisible));
        OnPropertyChanged(nameof(IsSettingsVisible));
        OnPropertyChanged(nameof(IsAboutVisible));
    }

    [RelayCommand]
    private async Task RefreshAsync(CancellationToken ct)
    {
        var baseUrl = (ApiBaseUrl ?? "").Trim().TrimEnd('/');
        if (string.IsNullOrWhiteSpace(baseUrl)) { Status = "Set the API base URL in Settings first."; return; }
        try
        {
            _http.BaseAddress = new Uri(baseUrl);
            var assets = await _http.GetFromJsonAsync<List<Asset>>("/api/assets", ct) ?? [];
            var findings = await _http.GetFromJsonAsync<List<Finding>>("/api/findings", ct) ?? [];
            Assets.Clear(); Findings.Clear();
            foreach (var a in assets) Assets.Add(a);
            foreach (var f in findings) Findings.Add(f);
            Status = $"Connected to {baseUrl}: {assets.Count} asset(s), {findings.Count} finding(s).";
        }
        catch (Exception ex)
        {
            Status = $"Cannot reach API at {baseUrl}: {ex.Message}. Start the API (dotnet run --project src/CyberSentinel.Api or the Python core) and retry.";
        }
    }
}
