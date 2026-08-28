using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace GuardianCleaner.Windows.Models;

public enum SmartSoftwareSourceKind
{
    InstalledSoftware,
    Executable,
    Shortcut,
    Directory
}

public enum SmartEvidenceKind
{
    Directory,
    File,
    Registry,
    Startup,
    Service,
    ScheduledTask,
    Keyword
}

public enum SmartConfidence
{
    Confirmed,
    Likely,
    Reference
}

public enum SmartSafetyState
{
    Allowed,
    Review,
    Rejected
}

public sealed class SmartSoftwareSource
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public SmartSoftwareSourceKind Kind { get; init; }
    public string Name { get; init; } = string.Empty;
    public string Publisher { get; init; } = string.Empty;
    public string ExecutablePath { get; init; } = string.Empty;
    public string InstallDirectory { get; init; } = string.Empty;
    public bool HasDigitalSignature { get; init; }
    public List<RuleRegistryEntry> UninstallEntries { get; init; } = [];
    public string ExistingState { get; set; } = "可新增";

    public string SourceText => Kind switch
    {
        SmartSoftwareSourceKind.InstalledSoftware => "已安装软件",
        SmartSoftwareSourceKind.Executable => "EXE 文件",
        SmartSoftwareSourceKind.Shortcut => "快捷方式",
        _ => "安装目录"
    };

    public string LocationText => string.IsNullOrWhiteSpace(InstallDirectory) ? "未记录安装位置" : InstallDirectory;
    public string PublisherText => string.IsNullOrWhiteSpace(Publisher) ? "发布者未知" : Publisher;
    public string SearchText => $"{Name} {Publisher} {InstallDirectory}";
}

public sealed class SmartRuleEvidence : INotifyPropertyChanged
{
    private bool _isSelected;

    public SmartEvidenceKind Kind { get; init; }
    public SmartConfidence Confidence { get; init; }
    public SmartSafetyState SafetyState { get; init; }
    public string Value { get; init; } = string.Empty;
    public string DisplayValue { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
    public string SafetyMessage { get; init; } = string.Empty;
    public RuleRegistryEntry? RegistryEntry { get; init; }
    public bool CanSelect { get; init; } = true;

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            var next = CanSelect && value;
            if (_isSelected == next) return;
            _isSelected = next;
            OnPropertyChanged();
        }
    }

    public string KindText => Kind switch
    {
        SmartEvidenceKind.Directory => "目录",
        SmartEvidenceKind.File => "文件",
        SmartEvidenceKind.Registry => "注册表",
        SmartEvidenceKind.Startup => "启动项",
        SmartEvidenceKind.Service => "服务",
        SmartEvidenceKind.ScheduledTask => "计划任务",
        _ => "识别词"
    };

    public string ConfidenceText => Confidence switch
    {
        SmartConfidence.Confirmed => "确定关联",
        SmartConfidence.Likely => "可能关联",
        _ => "仅供参考"
    };

    public string SafetyText => SafetyState switch
    {
        SmartSafetyState.Allowed => "可加入",
        SmartSafetyState.Review => "需确认",
        _ => "已拦截"
    };

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnPropertyChanged([CallerMemberName] string? propertyName = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}

public sealed class SmartRuleAnalysisResult
{
    public required SmartSoftwareSource Source { get; init; }
    public List<SmartRuleEvidence> Evidence { get; init; } = [];
    public List<string> Warnings { get; init; } = [];
    public string SuggestedName { get; init; } = string.Empty;

    public int ConfirmedCount => Evidence.Count(x => x.Confidence == SmartConfidence.Confirmed && x.SafetyState == SmartSafetyState.Allowed);
    public int ReviewCount => Evidence.Count(x => x.Confidence != SmartConfidence.Confirmed || x.SafetyState != SmartSafetyState.Allowed);
    public int RejectedCount => Evidence.Count(x => x.SafetyState == SmartSafetyState.Rejected);
}

public sealed record SmartRuleDraftResult(CleanupRule Rule, CleanupRule? ExistingRule, bool IsMandatory360);
