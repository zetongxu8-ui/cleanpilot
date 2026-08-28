using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using GuardianCleaner.Windows.Models;
using GuardianCleaner.Windows.Services;
using Microsoft.Win32;

namespace GuardianCleaner.Windows.Views;

public partial class SmartRuleWizard : UserControl
{
    private readonly ObservableCollection<SmartSoftwareSource> _visibleSources = [];
    private readonly List<SmartSoftwareSource> _allSources = [];
    private IReadOnlyList<CleanupRule> _existingRules = [];
    private SmartRuleAnalysisResult? _analysis;
    private CancellationTokenSource? _analysisCancellation;
    private WizardState _state = WizardState.Select;

    public SmartRuleWizard()
    {
        InitializeComponent();
        SourcesGrid.ItemsSource = _visibleSources;
    }

    public event EventHandler? CloseRequested;
    public event EventHandler<SmartRuleWizardCompletedEventArgs>? Completed;
    public event EventHandler<SmartRuleWizardManualEventArgs>? ManualRequested;

    internal async Task InitializeAsync(IReadOnlyList<CleanupRule> existingRules)
    {
        _existingRules = existingRules;
        _analysis = null;
        SearchBox.Text = string.Empty;
        SetState(WizardState.Select);
        LoadingOverlay.Visibility = Visibility.Visible;
        PrimaryButton.IsEnabled = false;
        try
        {
            var sources = await InstalledSoftwareCatalog.DiscoverAsync();
            _allSources.Clear();
            foreach (var source in sources)
            {
                MarkExisting(source);
                _allSources.Add(source);
            }
            ApplyFilter();
            FooterStatusText.Text = $"已读取 {_allSources.Count} 个软件 · 选择后只读分析";
        }
        catch (Exception ex)
        {
            SourceHelpText.Text = "读取已安装软件失败：" + ex.Message + "。仍可选择 EXE、快捷方式或目录。";
            FooterStatusText.Text = "已安装软件列表读取失败";
        }
        finally
        {
            LoadingOverlay.Visibility = Visibility.Collapsed;
            PrimaryButton.IsEnabled = SourcesGrid.SelectedItem is SmartSoftwareSource;
        }
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        SearchHint.Visibility = string.IsNullOrEmpty(SearchBox.Text) ? Visibility.Visible : Visibility.Collapsed;
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        var query = SearchBox.Text.Trim();
        _visibleSources.Clear();
        foreach (var source in _allSources.Where(x => query.Length == 0 || x.SearchText.Contains(query, StringComparison.CurrentCultureIgnoreCase)).Take(500))
            _visibleSources.Add(source);
    }

    private void SourcesGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (SourcesGrid.SelectedItem is not SmartSoftwareSource source)
        {
            PrimaryButton.IsEnabled = false;
            return;
        }
        PrimaryButton.IsEnabled = true;
        SourceHelpText.Text = source.ExistingState == "已有规则"
            ? "该软件已存在于清理名单。分析完成后会先显示合并确认，不会重复创建。"
            : "已选择软件。下一步会核对卸载记录、目录、启动项、服务、计划任务和限定残留位置。";
    }

    private async void ChooseExe_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Filter = "Windows 程序 (*.exe)|*.exe", CheckFileExists = true, Multiselect = false };
        if (dialog.ShowDialog() == true) await AddExternalAsync(() => SoftwareSourceResolver.ResolveExecutableAsync(dialog.FileName));
    }

    private async void ChooseShortcut_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Filter = "Windows 快捷方式 (*.lnk)|*.lnk", CheckFileExists = true, Multiselect = false };
        if (dialog.ShowDialog() == true) await AddExternalAsync(() => SoftwareSourceResolver.ResolveShortcutAsync(dialog.FileName));
    }

    private async void ChooseDirectory_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "选择具体的软件安装目录", Multiselect = false };
        if (dialog.ShowDialog() != true) return;
        await AddDirectorySourcesAsync(dialog.FolderName);
    }

    private void DropZone_DragOver(object sender, DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private async void DropZone_Drop(object sender, DragEventArgs e)
    {
        if (e.Data.GetData(DataFormats.FileDrop) is not string[] paths || paths.Length == 0) return;
        var path = paths[0];
        if (Directory.Exists(path)) { await AddDirectorySourcesAsync(path); return; }
        if (path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
            await AddExternalAsync(() => SoftwareSourceResolver.ResolveShortcutAsync(path));
        else if (path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            await AddExternalAsync(() => SoftwareSourceResolver.ResolveExecutableAsync(path));
        else
            ShowSourceError("只支持 Windows 快捷方式、EXE 或安装目录。");
    }

    private async Task AddExternalAsync(Func<Task<SmartSoftwareSource>> factory)
    {
        LoadingText.Text = "正在读取文件身份…";
        LoadingOverlay.Visibility = Visibility.Visible;
        try { AddAndSelect(await factory()); }
        catch (Exception ex) { ShowSourceError(ex.Message); }
        finally { LoadingOverlay.Visibility = Visibility.Collapsed; }
    }

    private async Task AddDirectorySourcesAsync(string path)
    {
        LoadingText.Text = "正在读取目录中的程序身份…";
        LoadingOverlay.Visibility = Visibility.Visible;
        try
        {
            var sources = await SoftwareSourceResolver.ResolveDirectoryAsync(path);
            foreach (var source in sources.Reverse()) AddExternalSource(source);
            ApplyFilter();
            SourcesGrid.SelectedItem = sources.FirstOrDefault();
            SourcesGrid.ScrollIntoView(SourcesGrid.SelectedItem);
            SourceHelpText.Text = sources.Count > 1
                ? $"这个目录里识别到 {sources.Count} 个程序身份，请在左侧选择正确的一项。"
                : "已读取安装目录，可以开始分析。";
        }
        catch (Exception ex) { ShowSourceError(ex.Message); }
        finally { LoadingOverlay.Visibility = Visibility.Collapsed; }
    }

    private void AddAndSelect(SmartSoftwareSource source)
    {
        AddExternalSource(source);
        SearchBox.Text = string.Empty;
        ApplyFilter();
        SourcesGrid.SelectedItem = _visibleSources.FirstOrDefault(x => x.Id == source.Id);
        SourcesGrid.ScrollIntoView(SourcesGrid.SelectedItem);
    }

    private void AddExternalSource(SmartSoftwareSource source)
    {
        MarkExisting(source);
        _allSources.RemoveAll(x => x.Id.Equals(source.Id, StringComparison.OrdinalIgnoreCase));
        _allSources.Insert(0, source);
    }

    private void MarkExisting(SmartSoftwareSource source)
    {
        var name = SmartRuleDiscoveryService.NormalizeIdentity(source.Name);
        source.ExistingState = _existingRules.Any(rule =>
            SmartRuleDiscoveryService.NormalizeIdentity(rule.Name) == name ||
            (!string.IsNullOrWhiteSpace(source.InstallDirectory) && rule.Directories.Contains(source.InstallDirectory, StringComparer.OrdinalIgnoreCase)))
            ? "已有规则"
            : "可新增";
    }

    private async void Primary_Click(object sender, RoutedEventArgs e)
    {
        if (_state == WizardState.Select) await AnalyzeSelectedAsync();
        else if (_state == WizardState.Review) CompleteRule();
    }

    private async Task AnalyzeSelectedAsync()
    {
        if (SourcesGrid.SelectedItem is not SmartSoftwareSource source) return;
        _analysisCancellation?.Dispose();
        _analysisCancellation = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        SetState(WizardState.Analyzing);
        AnalyzeSoftwareText.Text = $"正在分析：{source.Name}";
        var progress = new Progress<string>(message => AnalyzeStatusText.Text = message);
        try
        {
            _analysis = await SmartRuleDiscoveryService.AnalyzeAsync(source, progress, _analysisCancellation.Token);
            ShowReview(_analysis);
        }
        catch (OperationCanceledException)
        {
            SetState(WizardState.Select);
            SourceHelpText.Text = "分析已取消，没有保存任何内容。";
        }
        catch (Exception ex)
        {
            SetState(WizardState.Select);
            ShowSourceError("分析失败：" + ex.Message);
        }
    }

    private void ShowReview(SmartRuleAnalysisResult analysis)
    {
        EvidenceGrid.ItemsSource = analysis.Evidence;
        ReviewSoftwareText.Text = analysis.SuggestedName;
        ReviewPublisherText.Text = $"{analysis.Source.PublisherText}  ·  {analysis.Source.SourceText}  ·  新规则默认待确认";
        ConfirmedCountText.Text = $"确定关联 {analysis.ConfirmedCount}";
        ReviewCountText.Text = $"需人工判断 {analysis.ReviewCount}";
        WarningText.Text = analysis.Warnings.Count == 0
            ? "高置信度项目已预选；名称匹配项默认不选。保存前仍可逐项调整。"
            : string.Join("  ·  ", analysis.Warnings);
        SetState(WizardState.Review);
    }

    private void CompleteRule()
    {
        if (_analysis is null) return;
        EvidenceGrid.CommitEdit(DataGridEditingUnit.Cell, true);
        EvidenceGrid.CommitEdit(DataGridEditingUnit.Row, true);
        try
        {
            var draft = SmartRuleDraftBuilder.Build(_analysis, _existingRules);
            var finalRule = draft.Rule;
            string? existingId = null;
            if (draft.ExistingRule is not null)
            {
                var message = draft.IsMandatory360
                    ? "识别到 360 系列。所选安全范围将合并进不可关闭的 360 锁定规则，是否继续？"
                    : $"清理名单中已有“{draft.ExistingRule.Name}”。是否预览确认后合并，避免重复规则？";
                if (MessageBox.Show(message, "合并规则", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
                finalRule = SmartRuleDraftBuilder.Merge(draft.ExistingRule, draft.Rule);
                existingId = draft.ExistingRule.Id;
            }
            Completed?.Invoke(this, new SmartRuleWizardCompletedEventArgs(finalRule, existingId, draft.IsMandatory360));
        }
        catch (Exception ex)
        {
            WarningText.Text = ex.Message;
        }
    }

    private void Advanced_Click(object sender, RoutedEventArgs e)
    {
        var source = _analysis?.Source ?? SourcesGrid.SelectedItem as SmartSoftwareSource;
        if (source is not null && SmartRuleDraftBuilder.Is360Source(source))
        {
            MessageBox.Show("360 系列只能通过智能分析合并进锁定规则，不能创建可编辑副本。", "360 锁定规则", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        CleanupRule draft;
        if (_analysis is not null)
        {
            try { draft = SmartRuleDraftBuilder.Build(_analysis, []).Rule; }
            catch { draft = CreateManualDraft(source); }
        }
        else draft = CreateManualDraft(source);
        ManualRequested?.Invoke(this, new SmartRuleWizardManualEventArgs(draft));
    }

    private static CleanupRule CreateManualDraft(SmartSoftwareSource? source) => new()
    {
        Name = source?.Name ?? "新软件",
        Publisher = source?.Publisher ?? string.Empty,
        Enabled = false,
        Source = "用户添加",
        MatchTerms = source is null || source.Name.Length < 2 ? [] : [source.Name],
        Directories = source is null || string.IsNullOrWhiteSpace(source.InstallDirectory) ? [] : [source.InstallDirectory],
        Files = source is null || string.IsNullOrWhiteSpace(source.ExecutablePath) ? [] : [source.ExecutablePath],
        RegistryKeys = source?.UninstallEntries.Select(x => new RuleRegistryEntry { Hive = x.Hive, SubKey = x.SubKey }).ToList() ?? []
    };

    private void Back_Click(object sender, RoutedEventArgs e)
    {
        _analysisCancellation?.Cancel();
        SetState(WizardState.Select);
    }

    private void CancelAnalysis_Click(object sender, RoutedEventArgs e) => _analysisCancellation?.Cancel();
    private void Close_Click(object sender, RoutedEventArgs e) { _analysisCancellation?.Cancel(); CloseRequested?.Invoke(this, EventArgs.Empty); }

    private void SetState(WizardState state)
    {
        _state = state;
        SelectPanel.Visibility = state == WizardState.Select ? Visibility.Visible : Visibility.Collapsed;
        AnalyzePanel.Visibility = state == WizardState.Analyzing ? Visibility.Visible : Visibility.Collapsed;
        ReviewPanel.Visibility = state == WizardState.Review ? Visibility.Visible : Visibility.Collapsed;
        BackButton.Visibility = state == WizardState.Review ? Visibility.Visible : Visibility.Collapsed;
        AdvancedButton.Visibility = state == WizardState.Analyzing ? Visibility.Collapsed : Visibility.Visible;
        CancelAnalysisButton.Visibility = state == WizardState.Analyzing ? Visibility.Visible : Visibility.Collapsed;
        PrimaryButton.Visibility = state == WizardState.Analyzing ? Visibility.Collapsed : Visibility.Visible;
        PrimaryButton.Content = state == WizardState.Review ? "生成待确认规则  →" : "分析所选软件  →";
        StepBadge.Text = state switch
        {
            WizardState.Select => "第 1 步 · 选择软件",
            WizardState.Analyzing => "第 2 步 · 本地分析",
            _ => "第 3 步 · 证据预览"
        };
        WizardTitle.Text = state == WizardState.Review ? "确认关联证据" : "智能新增软件";
        FooterStatusText.Text = state switch
        {
            WizardState.Select => "智能分析不会自动启用或清理软件",
            WizardState.Analyzing => "只读分析中 · 不会修改任何文件或规则",
            _ => "只有你勾选并确认的安全项目才会进入规则"
        };
    }

    private void ShowSourceError(string message)
    {
        SourceHelpText.Text = message;
        FooterStatusText.Text = "需要重新选择";
    }

    private enum WizardState { Select, Analyzing, Review }
}

public sealed class SmartRuleWizardCompletedEventArgs(CleanupRule rule, string? existingRuleId, bool mandatory360) : EventArgs
{
    public CleanupRule Rule { get; } = rule;
    public string? ExistingRuleId { get; } = existingRuleId;
    public bool Mandatory360 { get; } = mandatory360;
}

public sealed class SmartRuleWizardManualEventArgs(CleanupRule draft) : EventArgs
{
    public CleanupRule Draft { get; } = draft;
}
