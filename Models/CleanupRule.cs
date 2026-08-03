namespace GuardianCleaner.Windows.Models;

public sealed class CleanupRule
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public string Publisher { get; set; } = string.Empty;
    public bool Enabled { get; set; }
    public bool Mandatory { get; set; }
    public string Source { get; set; } = "用户添加";
    public List<string> MatchTerms { get; set; } = [];
    public List<string> Directories { get; set; } = [];
    public List<string> Files { get; set; } = [];
    public List<RuleRegistryEntry> RegistryKeys { get; set; } = [];
    public List<string> ServiceNames { get; set; } = [];
    public List<string> RunValueNames { get; set; } = [];

    public string ScopeSummary => $"{Directories.Count} 目录 · {Files.Count} 文件 · {RegistryKeys.Count} 注册表";
    public string StateText => Mandatory ? "强制清理" : Enabled ? "已启用" : "待确认";

    public CleanupRule Clone() => new()
    {
        Id = Id, Name = Name, Publisher = Publisher, Enabled = Enabled, Mandatory = Mandatory, Source = Source,
        MatchTerms = [.. MatchTerms], Directories = [.. Directories], Files = [.. Files],
        RegistryKeys = RegistryKeys.Select(x => new RuleRegistryEntry { Hive = x.Hive, SubKey = x.SubKey }).ToList(),
        ServiceNames = [.. ServiceNames], RunValueNames = [.. RunValueNames]
    };
}

public sealed class RuleRegistryEntry
{
    public RegistryHiveKind Hive { get; set; }
    public string SubKey { get; set; } = string.Empty;
    public override string ToString() => $"{(Hive == RegistryHiveKind.CurrentUser ? "HKCU" : "HKLM")}\\{SubKey}";
}

public sealed record InstalledAppCandidate(
    string Name,
    string Publisher,
    string InstallLocation,
    RegistryHiveKind Hive,
    string UninstallSubKey);
