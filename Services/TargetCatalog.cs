using GuardianCleaner.Windows.Models;

namespace GuardianCleaner.Windows.Services;

internal static class TargetCatalog
{
    internal static IReadOnlyList<string> Markers => RuleStore.GetActiveRules()
        .SelectMany(x => x.MatchTerms).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    internal static IReadOnlyList<string> ServiceNames => RuleStore.GetActiveRules()
        .SelectMany(x => x.ServiceNames).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    internal static IReadOnlyList<string> RunValueNames => RuleStore.GetActiveRules()
        .SelectMany(x => x.RunValueNames).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    internal static IReadOnlyList<DirectoryTarget> GetDirectoryTargets() => RuleStore.GetActiveRules()
        .SelectMany(rule => rule.Directories.Select((path, index) => new DirectoryTarget(
            $"dir.{rule.Id}.{index}", rule.Name, $"{rule.Name}目录", path)))
        .GroupBy(x => Path.GetFullPath(x.Path), StringComparer.OrdinalIgnoreCase)
        .Select(x => x.First()).ToArray();

    internal static IReadOnlyList<FileTarget> GetFileTargets() => RuleStore.GetActiveRules()
        .SelectMany(rule => rule.Files.Select((path, index) => new FileTarget(
            $"file.{rule.Id}.{index}", rule.Name, $"{rule.Name}文件", path)))
        .GroupBy(x => Path.GetFullPath(x.Path), StringComparer.OrdinalIgnoreCase)
        .Select(x => x.First()).ToArray();

    internal static IReadOnlyList<RegistryTarget> GetRegistryTargets() => RuleStore.GetActiveRules()
        .SelectMany(rule => rule.RegistryKeys.Select((entry, index) => new RegistryTarget(
            $"reg.{rule.Id}.{index}", rule.Name, $"{rule.Name}配置", entry.Hive, entry.SubKey)))
        .GroupBy(x => $"{x.Hive}|{x.SubKey}", StringComparer.OrdinalIgnoreCase)
        .Select(x => x.First()).ToArray();
}
