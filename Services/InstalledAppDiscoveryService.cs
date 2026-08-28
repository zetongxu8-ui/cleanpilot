using GuardianCleaner.Windows.Models;

namespace GuardianCleaner.Windows.Services;

internal static class InstalledAppDiscoveryService
{
    internal static async Task<IReadOnlyList<CleanupRule>> DiscoverAsync(CancellationToken cancellationToken = default)
    {
        var sources = await InstalledSoftwareCatalog.DiscoverAsync(cancellationToken);
        return sources
            .Where(x => !string.IsNullOrWhiteSpace(x.InstallDirectory))
            .Select(source => new CleanupRule
            {
                Id = source.Id.Replace("installed.", "auto.", StringComparison.OrdinalIgnoreCase),
                Name = source.Name,
                Publisher = source.Publisher,
                Enabled = false,
                Source = "自动识别",
                MatchTerms = new[] { source.Name, Path.GetFileName(source.InstallDirectory) }
                    .Where(x => !string.IsNullOrWhiteSpace(x) && x.Length >= 2)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList(),
                Directories = [source.InstallDirectory],
                Files = string.IsNullOrWhiteSpace(source.ExecutablePath) ? [] : [source.ExecutablePath],
                RegistryKeys = source.UninstallEntries
                    .Select(x => new RuleRegistryEntry { Hive = x.Hive, SubKey = x.SubKey })
                    .ToList()
            })
            .OrderBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToArray();
    }
}
