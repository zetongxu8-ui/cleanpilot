using System.Security.Cryptography;
using System.Text;
using GuardianCleaner.Windows.Models;
using Microsoft.Win32;

namespace GuardianCleaner.Windows.Services;

internal static class InstalledSoftwareCatalog
{
    internal static Task<IReadOnlyList<SmartSoftwareSource>> DiscoverAsync(CancellationToken cancellationToken = default) =>
        Task.Run(() => Discover(cancellationToken), cancellationToken);

    private static IReadOnlyList<SmartSoftwareSource> Discover(CancellationToken cancellationToken)
    {
        var records = new List<CatalogRecord>();
        var roots = new[]
        {
            (RegistryHiveKind.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
            (RegistryHiveKind.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (RegistryHiveKind.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")
        };

        foreach (var (hive, root) in roots)
        foreach (var view in Environment.Is64BitOperatingSystem
                     ? new[] { RegistryView.Registry64, RegistryView.Registry32 }
                     : new[] { RegistryView.Registry32 })
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var baseKey = RegistryTools.OpenBase(hive, view);
                using var uninstall = baseKey.OpenSubKey(root, false);
                if (uninstall is null) continue;
                foreach (var subName in uninstall.GetSubKeyNames())
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    using var app = uninstall.OpenSubKey(subName, false);
                    if (IsHiddenSystemComponent(app)) continue;
                    var name = app?.GetValue("DisplayName")?.ToString()?.Trim() ?? string.Empty;
                    if (name.Length < 2 || IsSystemPackage(name)) continue;
                    var publisher = app?.GetValue("Publisher")?.ToString()?.Trim() ?? string.Empty;
                    var displayIcon = app?.GetValue("DisplayIcon")?.ToString();
                    var executable = ResolveDisplayIcon(displayIcon);
                    var location = NormalizeDirectory(app?.GetValue("InstallLocation")?.ToString());
                    if (string.IsNullOrWhiteSpace(location) && !string.IsNullOrWhiteSpace(executable))
                        location = NormalizeDirectory(Path.GetDirectoryName(executable));
                    records.Add(new(name, publisher, executable, location, hive, $@"{root}\{subName}"));
                }
            }
            catch (OperationCanceledException) { throw; }
            catch { }
        }

        return records
            .GroupBy(x => BuildIdentity(x.Name, x.Publisher, x.InstallDirectory), StringComparer.OrdinalIgnoreCase)
            .Select(group =>
            {
                var first = group.OrderByDescending(x => !string.IsNullOrWhiteSpace(x.InstallDirectory)).First();
                var identity = BuildIdentity(first.Name, first.Publisher, first.InstallDirectory);
                return new SmartSoftwareSource
                {
                    Id = "installed." + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity)))[..16].ToLowerInvariant(),
                    Kind = SmartSoftwareSourceKind.InstalledSoftware,
                    Name = first.Name,
                    Publisher = first.Publisher,
                    ExecutablePath = first.ExecutablePath,
                    InstallDirectory = first.InstallDirectory,
                    HasDigitalSignature = !string.IsNullOrWhiteSpace(first.ExecutablePath) && SoftwareSourceResolver.HasDigitalSignature(first.ExecutablePath),
                    UninstallEntries = group
                        .Select(x => new RuleRegistryEntry { Hive = x.Hive, SubKey = x.UninstallSubKey })
                        .DistinctBy(x => $"{x.Hive}|{x.SubKey}", StringComparer.OrdinalIgnoreCase)
                        .ToList()
                };
            })
            .OrderBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToArray();
    }

    private static bool IsHiddenSystemComponent(RegistryKey? key)
    {
        var value = key?.GetValue("SystemComponent")?.ToString();
        return int.TryParse(value, out var flag) && flag == 1;
    }

    private static string ResolveDisplayIcon(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        try
        {
            var value = Environment.ExpandEnvironmentVariables(raw.Trim().Trim('"'));
            var comma = value.LastIndexOf(',');
            if (comma > 2) value = value[..comma].Trim().Trim('"');
            return File.Exists(value) && value.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                ? Path.GetFullPath(value)
                : string.Empty;
        }
        catch { return string.Empty; }
    }

    private static string NormalizeDirectory(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        try
        {
            var expanded = Environment.ExpandEnvironmentVariables(raw.Trim().Trim('"'));
            if (!Directory.Exists(expanded)) return string.Empty;
            return RuleSafety.ValidateDirectory(expanded);
        }
        catch { return string.Empty; }
    }

    private static string BuildIdentity(string name, string publisher, string location) =>
        $"{name.Trim()}|{publisher.Trim()}|{location.Trim()}";

    private static bool IsSystemPackage(string name) => new[]
    {
        "Microsoft Visual C++", "Windows SDK", "Windows Software Development Kit", "Microsoft .NET",
        "Update for Windows", "Security Update", "Microsoft Edge WebView2 Runtime"
    }.Any(x => name.StartsWith(x, StringComparison.OrdinalIgnoreCase));

    private sealed record CatalogRecord(
        string Name,
        string Publisher,
        string ExecutablePath,
        string InstallDirectory,
        RegistryHiveKind Hive,
        string UninstallSubKey);
}
