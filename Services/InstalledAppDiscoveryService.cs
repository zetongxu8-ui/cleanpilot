using System.Security.Cryptography;
using System.Text;
using GuardianCleaner.Windows.Models;
using Microsoft.Win32;

namespace GuardianCleaner.Windows.Services;

internal static class InstalledAppDiscoveryService
{
    internal static Task<IReadOnlyList<CleanupRule>> DiscoverAsync(CancellationToken cancellationToken = default) =>
        Task.Run(() => Discover(cancellationToken), cancellationToken);

    private static IReadOnlyList<CleanupRule> Discover(CancellationToken cancellationToken)
    {
        var candidates = new List<InstalledAppCandidate>();
        var roots = new[]
        {
            (RegistryHiveKind.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
            (RegistryHiveKind.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (RegistryHiveKind.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")
        };
        foreach (var (hive, root) in roots)
        foreach (var view in Environment.Is64BitOperatingSystem ? new[] { RegistryView.Registry64, RegistryView.Registry32 } : new[] { RegistryView.Registry32 })
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var baseKey = RegistryTools.OpenBase(hive, view);
                using var uninstall = baseKey.OpenSubKey(root, false);
                if (uninstall is null) continue;
                foreach (var subName in uninstall.GetSubKeyNames())
                {
                    using var app = uninstall.OpenSubKey(subName, false);
                    var systemComponent = app?.GetValue("SystemComponent")?.ToString();
                    if (int.TryParse(systemComponent, out var systemFlag) && systemFlag == 1) continue;
                    var name = app?.GetValue("DisplayName")?.ToString()?.Trim() ?? string.Empty;
                    if (name.Length < 2 || IsSystemPackage(name)) continue;
                    var publisher = app?.GetValue("Publisher")?.ToString()?.Trim() ?? string.Empty;
                    var location = app?.GetValue("InstallLocation")?.ToString()?.Trim().Trim('"') ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(location)) location = InferLocation(app?.GetValue("DisplayIcon")?.ToString());
                    if (string.IsNullOrWhiteSpace(location) || !Directory.Exists(location)) continue;
                    try { location = RuleSafety.ValidateDirectory(location); } catch { continue; }
                    candidates.Add(new(name, publisher, location, hive, $@"{root}\{subName}"));
                }
            }
            catch { }
        }

        return candidates.GroupBy(x => $"{x.Name}|{x.InstallLocation}", StringComparer.OrdinalIgnoreCase).Select(g =>
        {
            var x = g.First();
            var terms = new[] { x.Name, Path.GetFileName(x.InstallLocation) }.Where(t => t.Length >= 2).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            return new CleanupRule
            {
                Id = "auto." + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{x.Name}|{x.InstallLocation}")))[..16].ToLowerInvariant(),
                Name = x.Name, Publisher = x.Publisher, Enabled = false, Source = "自动识别",
                MatchTerms = terms, Directories = [x.InstallLocation],
                RegistryKeys = g.Select(y => new RuleRegistryEntry { Hive = y.Hive, SubKey = y.UninstallSubKey }).ToList()
            };
        }).OrderBy(x => x.Name).ToArray();
    }

    private static string InferLocation(string? displayIcon)
    {
        if (string.IsNullOrWhiteSpace(displayIcon)) return string.Empty;
        var value = Environment.ExpandEnvironmentVariables(displayIcon.Trim().Trim('"'));
        var comma = value.LastIndexOf(',');
        if (comma > 2) value = value[..comma].Trim().Trim('"');
        return File.Exists(value) ? Path.GetDirectoryName(value) ?? string.Empty : string.Empty;
    }

    private static bool IsSystemPackage(string name) => new[]
    {
        "Microsoft Visual C++", "Windows SDK", "Windows Software Development Kit", "Microsoft .NET", "Update for Windows", "Security Update"
    }.Any(x => name.StartsWith(x, StringComparison.OrdinalIgnoreCase));
}
