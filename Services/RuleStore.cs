using System.Text.Json;
using GuardianCleaner.Windows.Models;

namespace GuardianCleaner.Windows.Services;

internal static class RuleStore
{
    private static readonly object Sync = new();
    private static List<CleanupRule>? _cache;

    internal static IReadOnlyList<CleanupRule> GetAllRules()
    {
        lock (Sync)
        {
            _cache ??= LoadOptionalRules();
            return new[] { CreateMandatory360Rule() }.Concat(_cache.Select(x => x.Clone())).ToArray();
        }
    }

    internal static IReadOnlyList<CleanupRule> GetActiveRules() => GetAllRules().Where(x => x.Mandatory || x.Enabled).ToArray();

    internal static async Task SaveAsync(IEnumerable<CleanupRule> rules)
    {
        var materialized = rules.ToList();
        var mandatory = materialized.FirstOrDefault(x => string.Equals(x.Id, "builtin.360", StringComparison.OrdinalIgnoreCase));
        if (mandatory is not null) await Save360AugmentAsync(mandatory);
        var normalized = materialized.Where(x => !x.Mandatory && !string.Equals(x.Id, "builtin.360", StringComparison.OrdinalIgnoreCase))
            .Select(RuleSafety.NormalizeAndValidate)
            .GroupBy(x => x.Id, StringComparer.OrdinalIgnoreCase).Select(x => x.First()).ToList();
        AppPaths.EnsureDataDirectory();
        var temp = AppPaths.CleanupRulesFile + ".tmp";
        await File.WriteAllTextAsync(temp, JsonSerializer.Serialize(normalized, JsonOptions));
        File.Move(temp, AppPaths.CleanupRulesFile, true);
        lock (Sync) _cache = normalized.Select(x => x.Clone()).ToList();
    }

    internal static void Invalidate() { lock (Sync) _cache = null; }

    private static List<CleanupRule> LoadOptionalRules()
    {
        try
        {
            if (!File.Exists(AppPaths.CleanupRulesFile))
            {
                var defaults = CreateDefaultOptionalRules();
                AppPaths.EnsureDataDirectory();
                File.WriteAllText(AppPaths.CleanupRulesFile, JsonSerializer.Serialize(defaults, JsonOptions));
                return defaults;
            }
            var loaded = JsonSerializer.Deserialize<List<CleanupRule>>(File.ReadAllText(AppPaths.CleanupRulesFile), JsonOptions) ?? [];
            var valid = new List<CleanupRule>();
            foreach (var rule in loaded)
            {
                try { valid.Add(RuleSafety.NormalizeAndValidate(rule)); } catch { }
            }
            return valid;
        }
        catch { return CreateDefaultOptionalRules(); }
    }

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true, PropertyNameCaseInsensitive = true };

    private static CleanupRule CreateMandatory360Rule()
    {
        var rule = CreateMandatory360Base();
        try
        {
            if (!File.Exists(AppPaths.Mandatory360AugmentFile)) return rule;
            var extra = JsonSerializer.Deserialize<CleanupRule>(File.ReadAllText(AppPaths.Mandatory360AugmentFile), JsonOptions);
            if (extra is null) return rule;
            foreach (var path in extra.Directories) { try { rule.Directories.Add(RuleSafety.ValidateDirectory(path)); } catch { } }
            foreach (var entry in extra.RegistryKeys) { try { rule.RegistryKeys.Add(RuleSafety.ValidateRegistry(entry)); } catch { } }
            rule.MatchTerms.AddRange(extra.MatchTerms.Where(x => x.Length >= 2));
            rule.ServiceNames.AddRange(extra.ServiceNames);
            rule.RunValueNames.AddRange(extra.RunValueNames);
            rule.Directories = rule.Directories.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            rule.RegistryKeys = rule.RegistryKeys.DistinctBy(x => $"{x.Hive}|{x.SubKey}", StringComparer.OrdinalIgnoreCase).ToList();
            rule.MatchTerms = rule.MatchTerms.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }
        catch { }
        return rule;
    }

    private static CleanupRule CreateMandatory360Base()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var data = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        return new CleanupRule
        {
            Id = "builtin.360", Name = "360 系列", Publisher = "360", Enabled = true, Mandatory = true, Source = "系统锁定",
            MatchTerms = ["360se6", "360huabao", "360safe", "360softmgr", "liveupdate360"],
            Directories = Existing([Path.Combine(roaming, "360se6"), Path.Combine(roaming, "360huabao"), Path.Combine(local, "360"), Path.Combine(pf, "360"), Path.Combine(pf86, "360"), Path.Combine(data, "360safe")]),
            RegistryKeys = [Cu(@"Software\360"), Cu(@"Software\360ChromeX"), Cu(@"Software\360Safe"), Cu(@"Software\360Se"), Cu(@"Software\360se6"), Cu(@"Software\360SoftMgr"), Cu(@"Software\360SoftWareMgr"), Cu(@"Software\LiveUpdate360"), Cu(@"Software\Classes\360Safe.ext.1"), Cu(@"Software\Classes\360SeSES"), Lm(@"SOFTWARE\WOW6432Node\360Safe"), Lm(@"SOFTWARE\WOW6432Node\LiveUpdate360")],
            RunValueNames = ["360huabao"]
        };
    }

    private static async Task Save360AugmentAsync(CleanupRule mandatory)
    {
        var builtIn = CreateMandatory360Base();
        var extra = new CleanupRule
        {
            Id = "builtin.360.augment", Name = "360 自动识别扩展", Enabled = true, Mandatory = true, Source = "自动识别锁定",
            Directories = mandatory.Directories.Except(builtIn.Directories, StringComparer.OrdinalIgnoreCase).Select(RuleSafety.ValidateDirectory).ToList(),
            RegistryKeys = mandatory.RegistryKeys.Where(x => !builtIn.RegistryKeys.Any(y => y.Hive == x.Hive && y.SubKey.Equals(x.SubKey, StringComparison.OrdinalIgnoreCase))).Select(RuleSafety.ValidateRegistry).ToList(),
            MatchTerms = mandatory.MatchTerms.Except(builtIn.MatchTerms, StringComparer.OrdinalIgnoreCase).ToList(),
            ServiceNames = mandatory.ServiceNames.Except(builtIn.ServiceNames, StringComparer.OrdinalIgnoreCase).ToList(),
            RunValueNames = mandatory.RunValueNames.Except(builtIn.RunValueNames, StringComparer.OrdinalIgnoreCase).ToList()
        };
        AppPaths.EnsureDataDirectory();
        var temp = AppPaths.Mandatory360AugmentFile + ".tmp";
        await File.WriteAllTextAsync(temp, JsonSerializer.Serialize(extra, JsonOptions));
        File.Move(temp, AppPaths.Mandatory360AugmentFile, true);
    }

    private static List<CleanupRule> CreateDefaultOptionalRules()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var common = Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFiles);
        var data = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        return
        [
            new() { Id="default.pua", Name="已知广告型 PUA", Enabled=true, Source="内置可编辑", MatchTerms=["dhpingbao","duohuipingbao","wintoolbox","wintoolupdate"], Directories=Existing([Path.Combine(local,"dhpingbao"),Path.Combine(local,"winToolBox"),Path.Combine(local,"Temp","huabao_tmp")]), RegistryKeys=[Cu(@"Software\duohuipingbao"),Cu(@"Software\winToolBox"),Cu(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\winToolBox")], ServiceNames=["CClearUpdateSrv","pdfReaderUpdateSrv","WinInterceptUpdateSrv","WinToolBoxUpdateSrv"], RunValueNames=["duohuipingbao"] },
            new() { Id="default.quark", Name="夸克", Publisher="Quark", Enabled=true, Source="内置可编辑", MatchTerms=["quarkupdater","quarkhtm","qkclouddrive"], Directories=Existing([Path.Combine(local,"Programs","Common","Quark"),Path.Combine(local,"Programs","Quark"),Path.Combine(local,"Quark"),Path.Combine(local,"QuarkUpdater"),Path.Combine(roaming,"The Quark Authors"),Path.Combine(pf,"Quark"),Path.Combine(pf86,"Quark")]), RegistryKeys=[Cu(@"Software\Quark"),Cu(@"Software\Classes\qkclouddrive"),Cu(@"Software\Classes\QuarkHTM"),Cu(@"Software\Classes\QuarkUpdaterUpdate.Update3WebUser")] },
            new() { Id="default.iqiyi", Name="爱奇艺", Publisher="iQIYI", Enabled=true, Source="内置可编辑", MatchTerms=["iqiyi video","qiyiservice","ppstream"], Directories=Existing([Path.Combine(pf,"IQIYI Video"),Path.Combine(common,"IQIYI Video"),Path.Combine(roaming,"IQIYI Video"),Path.Combine(local,"IQIYI Video")]), RegistryKeys=[Lm(@"SOFTWARE\WOW6432Node\QiYi"),Cu(@"Software\IQIYI"),Lm(@"SOFTWARE\WOW6432Node\QiYi.Client"),Lm(@"SOFTWARE\Classes\iqiyi"),Lm(@"SOFTWARE\Classes\PPStream.FDS"),Lm(@"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\PPStream")], ServiceNames=["QiyiService"] },
            new() { Id="default.kugou", Name="酷狗", Publisher="KuGou", Enabled=true, Source="内置可编辑", MatchTerms=["kugou"], Directories=Existing([Path.Combine(data,"KuGou"),Path.Combine(roaming,"KuGou8"),Path.Combine(pf86,"KuGou")]), RegistryKeys=[Lm(@"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\酷狗音乐"),Cu(@"Software\KuGou"),Lm(@"SOFTWARE\WOW6432Node\KuGou")] },
            CreateSaidunRule()
        ];
    }

    internal static async Task ApplyMigrationsAsync()
    {
        const string schema = "2";
        try
        {
            AppPaths.EnsureDataDirectory();
            if (File.Exists(AppPaths.CleanupRulesMigrationFile) &&
                string.Equals(File.ReadAllText(AppPaths.CleanupRulesMigrationFile).Trim(), schema, StringComparison.Ordinal))
                return;

            var rules = GetAllRules().Select(x => x.Clone()).ToList();
            var existing = rules.FirstOrDefault(IsSaidunRule);
            if (existing is null)
                rules.Add(CreateSaidunRule());
            else
            {
                var index = rules.IndexOf(existing);
                rules[index] = EnrichKnownResiduals(existing);
            }

            await SaveAsync(rules);
            var temporary = AppPaths.CleanupRulesMigrationFile + ".tmp";
            await File.WriteAllTextAsync(temporary, schema);
            File.Move(temporary, AppPaths.CleanupRulesMigrationFile, true);
        }
        catch
        {
            // A rule migration must never prevent the local scanner from opening.
        }
    }

    private static CleanupRule CreateSaidunRule() => EnrichKnownResiduals(new()
    {
        Id = "default.saidun", Name = "赛盾 VPN", Publisher = "SaiDun VPN", Enabled = true,
        Source = "内置可编辑", MatchTerms = ["赛盾 VPN", "AppSaidun", "SaidunN"]
    });

    internal static CleanupRule EnrichKnownResiduals(CleanupRule input)
    {
        var rule = input.Clone();
        if (!IsSaidunRule(rule))
            return rule;

        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var data = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        rule.MatchTerms.AddRange(["赛盾 VPN", "AppSaidun", "SaidunN"]);
        rule.Directories.AddRange(Existing([
            Path.Combine(local, "AppSaidun"), Path.Combine(local, "SaidunN"), Path.Combine(local, "Programs", "SaidunN"),
            Path.Combine(roaming, "AppSaidun"), Path.Combine(roaming, "Microsoft", "Windows", "Start Menu", "Programs", "赛盾 VPN"),
            Path.Combine(pf, "SaidunN"), Path.Combine(pf86, "SaidunN")
        ]));
        rule.Files.Add(Path.Combine(data, "Lenovo", "LegionZone", "LeStoreData", "ico", "赛盾 VPN.ico"));
        rule.RegistryKeys.AddRange([
            Cu(@"Software\AppSaidun"), Cu(@"Software\SaiDun"), Cu(@"Software\赛盾 VPN"),
            Cu(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\赛盾 VPN"),
            Lm(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\赛盾 VPN"),
            Lm(@"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\赛盾 VPN")
        ]);
        rule.RunValueNames.AddRange(["AppSaidun", "SaidunN"]);
        rule.MatchTerms = rule.MatchTerms.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        rule.Directories = rule.Directories.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        rule.Files = rule.Files.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        rule.RegistryKeys = rule.RegistryKeys.DistinctBy(x => $"{x.Hive}|{x.SubKey}", StringComparer.OrdinalIgnoreCase).ToList();
        rule.RunValueNames = rule.RunValueNames.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return rule;
    }

    private static bool IsSaidunRule(CleanupRule rule)
    {
        var identity = string.Join(' ', new[] { rule.Name, rule.Publisher }
            .Concat(rule.MatchTerms).Concat(rule.Directories).Concat(rule.Files));
        return identity.Contains("saidun", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("赛盾", StringComparison.OrdinalIgnoreCase);
    }

    private static List<string> Existing(IEnumerable<string> paths) => paths.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    private static RuleRegistryEntry Cu(string key) => new() { Hive = RegistryHiveKind.CurrentUser, SubKey = key };
    private static RuleRegistryEntry Lm(string key) => new() { Hive = RegistryHiveKind.LocalMachine, SubKey = key };
}
