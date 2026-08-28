using GuardianCleaner.Windows.Models;

namespace GuardianCleaner.Windows.Services;

internal static class SmartRuleDraftBuilder
{
    internal static SmartRuleDraftResult Build(SmartRuleAnalysisResult analysis, IReadOnlyList<CleanupRule> existingRules)
    {
        var selected = analysis.Evidence.Where(x => x.IsSelected && x.CanSelect && x.SafetyState != SmartSafetyState.Rejected).ToArray();
        if (selected.Length == 0) throw new ArgumentException("请至少勾选一条可以安全加入的证据。");

        var rule = new CleanupRule
        {
            Name = analysis.SuggestedName,
            Publisher = analysis.Source.Publisher,
            Enabled = false,
            Source = "智能向导",
            Directories = selected.Where(x => x.Kind == SmartEvidenceKind.Directory).Select(x => x.Value).ToList(),
            Files = selected.Where(x => x.Kind == SmartEvidenceKind.File).Select(x => x.Value).ToList(),
            RegistryKeys = selected.Where(x => x.Kind == SmartEvidenceKind.Registry && x.RegistryEntry is not null)
                .Select(x => new RuleRegistryEntry { Hive = x.RegistryEntry!.Hive, SubKey = x.RegistryEntry.SubKey }).ToList(),
            ServiceNames = selected.Where(x => x.Kind == SmartEvidenceKind.Service).Select(x => x.Value).ToList(),
            RunValueNames = selected.Where(x => x.Kind == SmartEvidenceKind.Startup).Select(x => x.Value).ToList(),
            MatchTerms = selected.Where(x => x.Kind == SmartEvidenceKind.Keyword).Select(x => x.Value).ToList()
        };

        rule = RuleSafety.NormalizeAndValidate(rule);
        var mandatory360 = Is360Source(analysis.Source, rule);
        var existing = mandatory360
            ? existingRules.FirstOrDefault(x => x.Id.Equals("builtin.360", StringComparison.OrdinalIgnoreCase))
            : FindExisting(rule, existingRules);
        return new SmartRuleDraftResult(rule, existing, mandatory360);
    }

    internal static CleanupRule Merge(CleanupRule existing, CleanupRule incoming)
    {
        var merged = existing.Clone();
        merged.Directories.AddRange(incoming.Directories);
        merged.Files.AddRange(incoming.Files);
        merged.RegistryKeys.AddRange(incoming.RegistryKeys.Select(x => new RuleRegistryEntry { Hive = x.Hive, SubKey = x.SubKey }));
        merged.ServiceNames.AddRange(incoming.ServiceNames);
        merged.RunValueNames.AddRange(incoming.RunValueNames);
        merged.MatchTerms.AddRange(incoming.MatchTerms);
        merged.Directories = merged.Directories.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        merged.Files = merged.Files.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        merged.RegistryKeys = merged.RegistryKeys.DistinctBy(x => $"{x.Hive}|{x.SubKey}", StringComparer.OrdinalIgnoreCase).ToList();
        merged.ServiceNames = merged.ServiceNames.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        merged.RunValueNames = merged.RunValueNames.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        merged.MatchTerms = merged.MatchTerms.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (!merged.Mandatory) merged = RuleSafety.NormalizeAndValidate(merged);
        return merged;
    }

    internal static CleanupRule? FindExisting(CleanupRule candidate, IReadOnlyList<CleanupRule> existingRules)
    {
        var name = SmartRuleDiscoveryService.NormalizeIdentity(candidate.Name);
        var publisher = SmartRuleDiscoveryService.NormalizeIdentity(candidate.Publisher);
        return existingRules.FirstOrDefault(existing =>
            existing.Id.Equals(candidate.Id, StringComparison.OrdinalIgnoreCase) ||
            (SmartRuleDiscoveryService.NormalizeIdentity(existing.Name) == name &&
             (publisher.Length == 0 || SmartRuleDiscoveryService.NormalizeIdentity(existing.Publisher) == publisher)) ||
            existing.Directories.Intersect(candidate.Directories, StringComparer.OrdinalIgnoreCase).Any() ||
            existing.Files.Intersect(candidate.Files, StringComparer.OrdinalIgnoreCase).Any() ||
            existing.RegistryKeys.Any(x => candidate.RegistryKeys.Any(y => x.Hive == y.Hive && x.SubKey.Equals(y.SubKey, StringComparison.OrdinalIgnoreCase))));
    }

    internal static bool Is360Source(SmartSoftwareSource source, CleanupRule? rule = null)
    {
        var identity = string.Join(' ', new[] { source.Name, source.Publisher, source.InstallDirectory, source.ExecutablePath, rule?.Name ?? string.Empty }
            .Concat(rule?.MatchTerms ?? []));
        return source.Name.Contains("360", StringComparison.OrdinalIgnoreCase) ||
               source.Publisher.Contains("Qihoo", StringComparison.OrdinalIgnoreCase) ||
               source.Publisher.Contains("奇虎", StringComparison.OrdinalIgnoreCase) ||
               source.Publisher.Contains("360.cn", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("360safe", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("360se", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("360 系列", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("奇虎360", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("qihoo 360", StringComparison.OrdinalIgnoreCase);
    }
}
