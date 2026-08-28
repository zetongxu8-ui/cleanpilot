using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using GuardianCleaner.Windows.Models;
using GuardianCleaner.Windows.Services;

namespace GuardianCleaner.Windows;

public partial class MainWindow : Window
{
    private readonly ObservableCollection<Finding> _findings = [];
    private readonly ObservableCollection<CleanupRule> _rules = [];
    private readonly List<AiService.AiChatTurn> _aiHistory = [];
    private CleanupRule? _editingRule;
    private bool _isNewRuleDraft;
    private bool _creatingAccount;
    private bool _adminUnlocked;
    private CancellationTokenSource? _aiRequestCts;

    public MainWindow()
    {
        InitializeComponent();
        FindingsGrid.ItemsSource = _findings;
        Closed += (_, _) => _aiRequestCts?.Cancel();
        Loaded += async (_, _) =>
        {
            Log("CleanPilot 已启动。所有检测都先只读执行。");
            await RefreshDefenderAsync();
        };
    }

    private async void Scan_Click(object sender, RoutedEventArgs e) => await ScanAsync();

    private void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void Maximize_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    private void ActivityLog_Click(object sender, RoutedEventArgs e)
    {
        if (LogBox.Visibility != Visibility.Visible) ToggleLog();
        LogBox.Focus();
        LogBox.ScrollToEnd();
    }

    private void ToggleLog_Click(object sender, RoutedEventArgs e) => ToggleLog();

    private void ToggleLog()
    {
        var expand = LogBox.Visibility != Visibility.Visible;
        LogBox.Visibility = expand ? Visibility.Visible : Visibility.Collapsed;
        LogRow.Height = new GridLength(expand ? 142 : 58);
        ToggleLogButton.Content = expand ? "收起 ⌃" : "展开 ⌄";
        if (expand) LogBox.ScrollToEnd();
    }

    private async Task ScanAsync()
    {
        SetBusy(true, "正在检查…");
        Log("开始检查固定目标、启动项、服务、进程和计划任务。");
        try
        {
            var results = await ScannerService.ScanAsync();
            _findings.Clear();
            foreach (var item in results) _findings.Add(item);
            var confirmed = results.Count(x => x.IsConfirmedTarget);
            var reviewOnly = results.Count - confirmed;
            FindingCountText.Text = results.Count.ToString();
            ResultHint.Text = results.Count == 0 ? "没有发现已知目标" : $"{confirmed} 项已确认，{reviewOnly} 项仅供核对";
            HeadlineText.Text = confirmed == 0 ? "目前没有发现已知目标" : $"发现 {confirmed} 项已知目标";
            SummaryText.Text = results.Count == 0 ? "这不等于绝对安全，但已知目标没有命中。" : reviewOnly > 0 ? "另有需要了解的启动项；它们不会被自动删除。" : "多数属于软件或配置残留；可先看说明，再决定是否清理。";
            HealthGlyph.Text = confirmed == 0 ? "✓" : "!";
            HealthRing.Stroke = confirmed == 0 ? (System.Windows.Media.Brush)FindResource("Accent") : new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(255, 184, 86));
            StateText.Text = confirmed == 0 ? (reviewOnly == 0 ? "LOOKS CLEAR" : "REVIEW ONLY") : "KNOWN TARGETS FOUND";
            CleanButton.IsEnabled = confirmed > 0;
            Log($"检查完成：{confirmed} 项已知目标，{reviewOnly} 项仅供核对。");

            var settings = await SecureSettingsStore.LoadAsync();
            if (settings is { Enabled: true, AutoReview: true } && results.Count > 0)
                await AskAiAsync("请概括这些结果，告诉我哪些只是残留、哪些更值得先处理。");
        }
        catch (Exception ex) { Log("检查未完成：" + ex.Message); }
        finally { SetBusy(false, "开始安全检测  →"); }
    }

    private async void Clean_Click(object sender, RoutedEventArgs e)
    {
        if (!_findings.Any(x => x.IsConfirmedTarget)) { MessageBox.Show("当前没有可清理的已知目标；仅供核对的项目不会自动删除。", "CleanPilot"); return; }
        if (MessageBox.Show("360 系列始终包含在本次清理中；其他软件只处理清理名单里已启用的规则。继续吗？", "确认按名单清理", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        try
        {
            Log("等待 Windows 管理员授权。取消授权不会做任何更改。");
            var code = await ElevatedRunner.RunAsync("--elevated-clean");
            Log(code == 0 ? "清理命令执行完成，正在复查。" : "部分项目未能处理，正在复查剩余内容。");
            await ScanAsync();
        }
        catch (System.ComponentModel.Win32Exception) { Log("你取消了管理员授权，没有执行清理。"); }
        catch (Exception ex) { Log("清理未完成：" + ex.Message); }
    }

    private async void Protect_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Log("正在请求启用 Windows PUA、SmartScreen 与浏览器下载策略。");
            var code = await ElevatedRunner.RunAsync("--elevated-protect");
            ProtectionText.Text = code == 0 ? "已加固" : "部分生效";
            Log(code == 0 ? "基础防护已启用。" : "部分防护策略未能写入，请检查系统策略限制。");
            await RefreshDefenderAsync();
        }
        catch (System.ComponentModel.Win32Exception) { Log("你取消了管理员授权，没有修改防护设置。"); }
        catch (Exception ex) { Log("防护设置未完成：" + ex.Message); }
    }

    private async void DefenderScan_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Log("正在启动 Microsoft Defender 快速扫描。");
            var code = await ElevatedRunner.RunAsync("--elevated-defender-quick");
            Log(code == 0 ? "Defender 快速扫描已启动/完成。" : "Defender 扫描未能启动。");
            await RefreshDefenderAsync();
        }
        catch (System.ComponentModel.Win32Exception) { Log("你取消了管理员授权。"); }
    }

    private async Task RefreshDefenderAsync()
    {
        var status = await DefenderService.GetStatusAsync();
        DefenderText.Text = !status.Available ? "不可用" : status.RealtimeEnabled ? "运行中" : "未开启";
        DefenderHint.Text = status.PuaProtectionEnabled ? "实时防护 + PUA" : "PUA 防护待启用";
        ThreatCountText.Text = status.Available ? status.ActiveThreats.ToString() : "—";
        ProtectionText.Text = status.PuaProtectionEnabled ? "已加固" : "可增强";
    }

    private void FindingsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (FindingsGrid.SelectedItem is Finding item)
            ExplainText.Text = $"{item.Name}\n\n{item.PlainSummary}\n\n位置：{item.Detail}";
        UpdateAiContextText();
    }

    private void OpenAiChat_Click(object sender, RoutedEventArgs e)
    {
        AiChatOverlay.Visibility = Visibility.Visible;
        UpdateAiContextText();
        if (string.IsNullOrWhiteSpace(AiChatQuestionBox.Text))
            AiChatQuestionBox.Text = AiQuestionBox.Text.Trim();
        AiChatQuestionBox.Focus();
        AiChatQuestionBox.CaretIndex = AiChatQuestionBox.Text.Length;
    }

    private void CloseAiChat_Click(object sender, RoutedEventArgs e) => AiChatOverlay.Visibility = Visibility.Collapsed;

    private void ClearAiChat_Click(object sender, RoutedEventArgs e)
    {
        _aiRequestCts?.Cancel();
        _aiHistory.Clear();
        AiChatTranscriptBox.Text = "CleanPilot AI\n你好。你可以直接告诉我看到了什么，我会先说结论，再用小白能懂的方式解释风险和下一步。";
        AiChatQuestionBox.Text = string.Empty;
        AiChatStatusText.Text = "本次对话已清空；没有聊天内容被写入本地。";
        AiChatQuestionBox.Focus();
    }

    private void AiPrompt_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string prompt }) return;
        AiChatQuestionBox.Text = prompt;
        AiChatQuestionBox.Focus();
        AiChatQuestionBox.CaretIndex = AiChatQuestionBox.Text.Length;
    }

    private async void AiChatSend_Click(object sender, RoutedEventArgs e)
    {
        var question = AiChatQuestionBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(question))
        {
            AiChatStatusText.Text = "先输入你看到的程序名、提示文字或想问的问题。";
            AiChatQuestionBox.Focus();
            return;
        }

        _aiRequestCts?.Cancel();
        _aiRequestCts?.Dispose();
        _aiRequestCts = new CancellationTokenSource();
        var cancellationToken = _aiRequestCts.Token;
        var safeDisplayQuestion = AiService.RedactSensitiveText(question);
        try
        {
            AiChatSendButton.IsEnabled = false;
            AiChatSendButton.Content = "AI 正在分析…";
            AiChatStatusText.Text = "正在安全发送问题；路径不会随扫描摘要上传。";
            AppendAiTranscript("你", safeDisplayQuestion);

            var answer = await AiService.AskAsync(
                _findings,
                FindingsGrid.SelectedItem as Finding,
                _aiHistory,
                question,
                UseScanContextBox.IsChecked == true,
                cancellationToken);

            _aiHistory.Add(new AiService.AiChatTurn("user", safeDisplayQuestion));
            _aiHistory.Add(new AiService.AiChatTurn("assistant", answer));
            if (_aiHistory.Count > 8) _aiHistory.RemoveRange(0, _aiHistory.Count - 8);
            AppendAiTranscript("CleanPilot AI", answer);
            AiChatQuestionBox.Text = string.Empty;
            AiChatStatusText.Text = "回答完成。AI 只提供辅助判断，不会自动删除或修改电脑内容。";
            Log("AI 问答已完成；对话未写入本地记录。");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            AiChatStatusText.Text = "上一条 AI 请求已取消。";
        }
        catch (TaskCanceledException)
        {
            AppendAiTranscript("CleanPilot", "AI 接口响应超时，请检查网络和接口设置后重试。本地检测和清理不受影响。");
            AiChatStatusText.Text = "接口响应超时。";
        }
        catch (Exception ex)
        {
            AppendAiTranscript("CleanPilot", "AI 暂时不可用：" + SafeError(ex.Message) + "\n本地检测、清理和防护仍可正常使用。");
            AiChatStatusText.Text = "问题没有上传到其他备用服务；请检查 AI 接入设置。";
        }
        finally
        {
            AiChatSendButton.IsEnabled = true;
            AiChatSendButton.Content = "发送给 AI  →";
            AiChatQuestionBox.Focus();
        }
    }

    private void AppendAiTranscript(string speaker, string content)
    {
        if (!string.IsNullOrWhiteSpace(AiChatTranscriptBox.Text))
            AiChatTranscriptBox.Text += "\n\n";
        AiChatTranscriptBox.Text += speaker + "\n" + content.Trim();
        AiChatTranscriptScroll.ScrollToEnd();
    }

    private void UpdateAiContextText()
    {
        if (FindingsGrid.SelectedItem is Finding item)
            AiContextText.Text = $"当前上下文：已选择「{item.Name}」";
        else if (_findings.Count > 0)
            AiContextText.Text = $"当前上下文：本次检测 {_findings.Count} 项，未选择单项";
        else
            AiContextText.Text = "当前上下文：无需扫描，可直接提问";
    }

    private async Task AskAiAsync(string question)
    {
        _aiRequestCts?.Cancel();
        _aiRequestCts?.Dispose();
        _aiRequestCts = new CancellationTokenSource();
        var cancellationToken = _aiRequestCts.Token;
        try
        {
            AiAskButton.IsEnabled = false;
            AiAskButton.Content = "AI 思考中…";
            ExplainText.Text = "AI 正在整理说明…";
            ExplainText.Text = await AiService.ExplainAsync(_findings, question, cancellationToken);
            Log("AI 说明已生成。");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ExplainText.Text = "上一条 AI 请求已取消。";
        }
        catch (TaskCanceledException)
        {
            ExplainText.Text = "AI 接口响应超时。请检查网络和接口地址后重试。\n\n本地检测和清理不受影响。";
            Log("AI 请求超时；本地功能不受影响。");
        }
        catch (Exception ex)
        {
            ExplainText.Text = "AI 暂时不可用：" + SafeError(ex.Message) + "\n\n本地检测和清理不受影响。";
            Log("AI 说明未生成；本地功能不受影响。");
        }
        finally
        {
            AiAskButton.IsEnabled = true;
            AiAskButton.Content = "随时问 AI";
        }
    }

    private void OpenAdmin_Click(object sender, RoutedEventArgs e)
    {
        ModalOverlay.Visibility = Visibility.Visible;
        _creatingAccount = !AuthService.HasAccount;
        _adminUnlocked = false;
        LoginPanel.Visibility = Visibility.Visible;
        ResetPanel.Visibility = Visibility.Collapsed;
        AdminPanel.Visibility = Visibility.Collapsed;
        ModalActionButton.Visibility = Visibility.Visible;
        UsernameBox.Text = string.Empty;
        PasswordConfirmLabel.Visibility = _creatingAccount ? Visibility.Visible : Visibility.Collapsed;
        PasswordConfirmGrid.Visibility = _creatingAccount ? Visibility.Visible : Visibility.Collapsed;
        OpenResetButton.Visibility = _creatingAccount ? Visibility.Collapsed : Visibility.Visible;
        PasswordConfirmBox.Password = string.Empty;
        PasswordConfirmVisibleBox.Text = string.Empty;
        PasswordBox.Password = string.Empty;
        PasswordVisibleBox.Text = string.Empty;
        ShowAdminPasswordBox.IsChecked = false;
        LoginIntro.Text = _creatingAccount ? "首次使用：创建本机 AI 管理员。这个账户只管理 AI 接口，不影响检测与清理。" : "登录后才能查看或修改 AI 接口。电脑检测和清理不受影响。";
        ModalTitle.Text = _creatingAccount ? "创建 AI 管理员" : "AI 管理员登录";
        ModalActionButton.Content = _creatingAccount ? "创建并进入" : "登录";
        LoginError.Text = string.Empty;
    }

    private void OpenRules_Click(object sender, RoutedEventArgs e)
    {
        _isNewRuleDraft = false;
        _rules.Clear();
        foreach (var rule in RuleStore.GetAllRules()) _rules.Add(rule.Clone());
        RulesGrid.ItemsSource = _rules;
        RulesOverlay.Visibility = Visibility.Visible;
        RuleCountText.Text = $"{_rules.Count} 条";
        RuleSaveStateText.Text = "可添加、导入或选择规则修改；操作后立即保存";
        RuleSaveStateText.Foreground = (System.Windows.Media.Brush)FindResource("Muted");
        ApplyRuleButton.Content = "保存当前规则";
        RulesGrid.SelectedIndex = 0;
        Log("已打开清理名单。360 规则保持锁定，其他规则可编辑。");
    }

    private void CloseRules_Click(object sender, RoutedEventArgs e)
    {
        _isNewRuleDraft = false;
        RulesOverlay.Visibility = Visibility.Collapsed;
    }

    private void RulesGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (RulesGrid.SelectedItem is not CleanupRule rule) return;
        _isNewRuleDraft = false;
        _editingRule = rule;
        ApplyRuleButton.Content = "保存当前规则";
        ShowRuleInEditor(rule);
    }

    private void ShowRuleInEditor(CleanupRule rule)
    {
        RuleEditorTitle.Text = rule.Name;
        RuleEditorHint.Text = rule.Mandatory ? "360 是强制清理规则，不能关闭、修改或删除。" : $"来源：{rule.Source}。修改后点击“应用编辑”，最后保存名单。";
        RuleNameBox.Text = rule.Name;
        RulePublisherBox.Text = rule.Publisher;
        RuleEnabledBox.IsChecked = rule.Mandatory || rule.Enabled;
        RuleTermsBox.Text = string.Join("；", rule.MatchTerms);
        RuleDirectoriesBox.Text = string.Join(Environment.NewLine, rule.Directories);
        RuleFilesBox.Text = string.Join(Environment.NewLine, rule.Files);
        RuleRegistryBox.Text = string.Join(Environment.NewLine, rule.RegistryKeys.Select(x => x.ToString()));
        RuleErrorText.Text = string.Empty;
        SetRuleEditorLocked(rule.Mandatory);
    }

    private void SetRuleEditorLocked(bool locked)
    {
        RuleNameBox.IsReadOnly = locked;
        RulePublisherBox.IsReadOnly = locked;
        RuleTermsBox.IsReadOnly = locked;
        RuleDirectoriesBox.IsReadOnly = locked;
        RuleFilesBox.IsReadOnly = locked;
        RuleRegistryBox.IsReadOnly = locked;
        RuleEnabledBox.IsEnabled = !locked;
        ApplyRuleButton.IsEnabled = !locked;
        DeleteRuleButton.IsEnabled = !locked;
    }

    private async void DiscoverRules_Click(object sender, RoutedEventArgs e)
    {
        RuleErrorText.Text = string.Empty;
        try
        {
            RuleEditorHint.Text = "正在读取 Windows 已安装软件记录…";
            var discovered = await InstalledAppDiscoveryService.DiscoverAsync();
            var added = 0;
            var merged360 = 0;
            var mergedSaidun = 0;
            var mandatory360 = _rules.First(x => x.Id == "builtin.360");
            foreach (var discoveredCandidate in discovered)
            {
                var candidate = discoveredCandidate;
                if (Is360Candidate(candidate))
                {
                    mandatory360.Directories.AddRange(candidate.Directories);
                    mandatory360.RegistryKeys.AddRange(candidate.RegistryKeys);
                    mandatory360.MatchTerms.AddRange(candidate.MatchTerms);
                    mandatory360.Directories = mandatory360.Directories.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                    mandatory360.RegistryKeys = mandatory360.RegistryKeys.DistinctBy(x => $"{x.Hive}|{x.SubKey}", StringComparer.OrdinalIgnoreCase).ToList();
                    mandatory360.MatchTerms = mandatory360.MatchTerms.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                    merged360++;
                    continue;
                }
                if (IsSaidunCandidate(candidate))
                {
                    var existing = _rules.FirstOrDefault(IsSaidunCandidate);
                    if (existing is not null)
                    {
                        existing.Directories.AddRange(candidate.Directories);
                        existing.Files.AddRange(candidate.Files);
                        existing.RegistryKeys.AddRange(candidate.RegistryKeys);
                        existing.MatchTerms.AddRange(candidate.MatchTerms);
                        var enriched = RuleStore.EnrichKnownResiduals(existing);
                        var index = _rules.IndexOf(existing);
                        _rules[index] = enriched;
                        mergedSaidun++;
                        continue;
                    }
                    candidate = RuleStore.EnrichKnownResiduals(candidate);
                }
                if (_rules.Any(x => x.Id.Equals(candidate.Id, StringComparison.OrdinalIgnoreCase) ||
                                    x.Directories.Intersect(candidate.Directories, StringComparer.OrdinalIgnoreCase).Any())) continue;
                _rules.Add(candidate);
                added++;
            }
            RulesGrid.Items.Refresh();
            if (ReferenceEquals(RulesGrid.SelectedItem, mandatory360)) ShowRuleInEditor(mandatory360);
            RuleCountText.Text = $"{_rules.Count} 条";
            RuleEditorHint.Text = $"360 锁定范围合并 {merged360} 项；赛盾深度范围补齐 {mergedSaidun} 项；新增 {added} 条其他候选。";
            await RuleStore.SaveAsync(_rules);
            RuleSaveStateText.Text = added > 0 ? $"已导入并保存 {added} 个软件" : "没有发现新的可导入软件";
            RuleSaveStateText.Foreground = (System.Windows.Media.Brush)FindResource(added > 0 ? "Mint" : "Muted");
            Log($"自动识别完成：360 合并 {merged360} 项，赛盾补齐 {mergedSaidun} 项，新增 {added} 条未启用候选规则。");
        }
        catch (Exception ex) { RuleErrorText.Text = ex.Message; }
    }

    private async void NewRule_Click(object sender, RoutedEventArgs e)
    {
        RuleErrorText.Text = string.Empty;
        SmartWizardOverlay.Visibility = Visibility.Visible;
        try { await SmartWizardControl.InitializeAsync(_rules); }
        catch (Exception ex)
        {
            SmartWizardOverlay.Visibility = Visibility.Collapsed;
            RuleErrorText.Text = "智能向导启动失败：" + ex.Message;
        }
    }

    private void BeginManualRule(CleanupRule draft)
    {
        _isNewRuleDraft = true;
        _editingRule = draft;
        RulesGrid.SelectedItem = null;
        ShowRuleInEditor(_editingRule);
        ApplyRuleButton.Content = "添加并立即保存";
        RuleEditorTitle.Text = "添加一个软件";
        RuleEditorHint.Text = "智能向导已预填可验证信息。请检查并补充；保存后仍默认待确认，不会立即清理。";
        RuleSaveStateText.Text = "正在创建新规则，尚未保存";
        RuleSaveStateText.Foreground = (System.Windows.Media.Brush)FindResource("Amber");
        RuleNameBox.SelectAll();
        RuleNameBox.Focus();
    }

    private void SmartWizard_CloseRequested(object? sender, EventArgs e) =>
        SmartWizardOverlay.Visibility = Visibility.Collapsed;

    private void SmartWizard_ManualRequested(object? sender, GuardianCleaner.Windows.Views.SmartRuleWizardManualEventArgs e)
    {
        SmartWizardOverlay.Visibility = Visibility.Collapsed;
        BeginManualRule(e.Draft);
    }

    private async void SmartWizard_Completed(object? sender, GuardianCleaner.Windows.Views.SmartRuleWizardCompletedEventArgs e)
    {
        try
        {
            var proposedRules = _rules.Select(x => x.Clone()).ToList();
            CleanupRule saved;
            if (!string.IsNullOrWhiteSpace(e.ExistingRuleId))
            {
                var existing = proposedRules.FirstOrDefault(x => x.Id.Equals(e.ExistingRuleId, StringComparison.OrdinalIgnoreCase));
                if (existing is null) throw new InvalidOperationException("准备合并的原规则已经不存在，请重新分析。");
                var index = proposedRules.IndexOf(existing);
                proposedRules[index] = e.Rule;
                saved = proposedRules[index];
            }
            else
            {
                proposedRules.Add(e.Rule);
                saved = e.Rule;
            }

            await RuleStore.SaveAsync(proposedRules);
            _rules.Clear();
            foreach (var rule in proposedRules) _rules.Add(rule);
            SmartWizardOverlay.Visibility = Visibility.Collapsed;
            RulesGrid.SelectedItem = saved;
            RulesGrid.ScrollIntoView(saved);
            RuleCountText.Text = $"{_rules.Count} 条";
            RuleSaveStateText.Text = e.Mandatory360
                ? "已安全合并进 360 锁定规则"
                : string.IsNullOrWhiteSpace(e.ExistingRuleId) ? "已生成并保存待确认规则" : "已预览确认并合并规则";
            RuleSaveStateText.Foreground = (System.Windows.Media.Brush)FindResource("Mint");
            Log(e.Mandatory360
                ? "智能新增：证据已合并进 360 锁定规则。"
                : $"智能新增：已保存待确认规则“{saved.Name}”。");
        }
        catch (Exception ex)
        {
            RuleErrorText.Text = "智能规则保存失败：" + ex.Message;
            MessageBox.Show(RuleErrorText.Text, "CleanPilot", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private async void ApplyRule_Click(object sender, RoutedEventArgs e)
    {
        var wasNew = _isNewRuleDraft;
        if (!TryApplyRuleEditor()) return;
        try
        {
            await RuleStore.SaveAsync(_rules);
            _isNewRuleDraft = false;
            ApplyRuleButton.Content = "保存当前规则";
            RuleSaveStateText.Text = wasNew ? "已添加并保存到清理名单" : "当前规则已保存";
            RuleSaveStateText.Foreground = (System.Windows.Media.Brush)FindResource("Mint");
            Log(wasNew ? $"已添加清理规则：{_editingRule?.Name}。" : $"清理规则已保存：{_editingRule?.Name}。");
        }
        catch (Exception ex)
        {
            RuleErrorText.Text = "保存失败：" + ex.Message;
            RuleSaveStateText.Text = "尚未保存";
            RuleSaveStateText.Foreground = new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(236, 160, 173));
        }
    }

    private bool TryApplyRuleEditor()
    {
        if (_editingRule is null || _editingRule.Mandatory) return true;
        try
        {
            var candidate = new CleanupRule
            {
                Id = _editingRule.Id,
                Name = RuleNameBox.Text,
                Publisher = RulePublisherBox.Text,
                Enabled = RuleEnabledBox.IsChecked == true,
                Source = _editingRule.Source,
                MatchTerms = SplitValues(RuleTermsBox.Text, true),
                Directories = SplitValues(RuleDirectoriesBox.Text, false),
                Files = SplitValues(RuleFilesBox.Text, false),
                RegistryKeys = ParseRegistryEntries(RuleRegistryBox.Text),
                ServiceNames = [.. _editingRule.ServiceNames],
                RunValueNames = [.. _editingRule.RunValueNames]
            };
            candidate = RuleSafety.NormalizeAndValidate(candidate);
            var index = _rules.IndexOf(_editingRule);
            if (index >= 0) _rules[index] = candidate;
            else _rules.Add(candidate);
            _editingRule = candidate;
            RulesGrid.SelectedItem = candidate;
            RuleCountText.Text = $"{_rules.Count} 条";
            RuleErrorText.Text = string.Empty;
            return true;
        }
        catch (Exception ex)
        {
            RuleErrorText.Text = ex.Message;
            return false;
        }
    }

    private async void DeleteRule_Click(object sender, RoutedEventArgs e)
    {
        if (_editingRule is null || _editingRule.Mandatory) return;
        if (MessageBox.Show($"从名单中删除“{_editingRule.Name}”？这不会立即删除该软件。", "删除规则", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        var index = _rules.IndexOf(_editingRule);
        _rules.Remove(_editingRule);
        _editingRule = null;
        RuleCountText.Text = $"{_rules.Count} 条";
        RulesGrid.SelectedIndex = Math.Min(Math.Max(index - 1, 0), _rules.Count - 1);
        try
        {
            await RuleStore.SaveAsync(_rules);
            RuleSaveStateText.Text = "规则已从名单移除并保存";
            RuleSaveStateText.Foreground = (System.Windows.Media.Brush)FindResource("Mint");
        }
        catch (Exception ex)
        {
            RuleErrorText.Text = "移除后保存失败：" + ex.Message;
        }
    }

    private async void SaveRules_Click(object sender, RoutedEventArgs e)
    {
        if (!TryApplyRuleEditor()) return;
        try
        {
            await RuleStore.SaveAsync(_rules);
            RulesOverlay.Visibility = Visibility.Collapsed;
            Log($"清理名单已保存：360 强制规则 + {_rules.Count(x => !x.Mandatory && x.Enabled)} 条启用规则。");
            await ScanAsync();
        }
        catch (Exception ex) { RuleErrorText.Text = ex.Message; }
    }

    private static List<string> SplitValues(string text, bool allowSemicolon)
    {
        var separators = allowSemicolon ? new[] { '\r', '\n', ';', '；' } : new[] { '\r', '\n' };
        return text.Split(separators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
    }

    private static List<RuleRegistryEntry> ParseRegistryEntries(string text)
    {
        var entries = new List<RuleRegistryEntry>();
        foreach (var line in SplitValues(text, false))
        {
            if (line.StartsWith("HKCU\\", StringComparison.OrdinalIgnoreCase)) entries.Add(new() { Hive = RegistryHiveKind.CurrentUser, SubKey = line[5..] });
            else if (line.StartsWith("HKLM\\", StringComparison.OrdinalIgnoreCase)) entries.Add(new() { Hive = RegistryHiveKind.LocalMachine, SubKey = line[5..] });
            else throw new ArgumentException($"注册表格式不正确：{line}");
        }
        return entries;
    }

    private static bool Is360Candidate(CleanupRule rule) =>
        rule.Name.Contains("360", StringComparison.OrdinalIgnoreCase) ||
        rule.Publisher.Contains("Qihoo", StringComparison.OrdinalIgnoreCase) ||
        rule.Publisher.Contains("奇虎", StringComparison.OrdinalIgnoreCase) ||
        rule.Publisher.Contains("360.cn", StringComparison.OrdinalIgnoreCase);

    private static bool IsSaidunCandidate(CleanupRule rule)
    {
        var identity = string.Join(' ', new[] { rule.Name, rule.Publisher }
            .Concat(rule.MatchTerms).Concat(rule.Directories).Concat(rule.Files));
        return identity.Contains("saidun", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("赛盾", StringComparison.OrdinalIgnoreCase);
    }

    private void CloseModal_Click(object sender, RoutedEventArgs e) => ModalOverlay.Visibility = Visibility.Collapsed;

    private void OpenReset_Click(object sender, RoutedEventArgs e)
    {
        LoginPanel.Visibility = Visibility.Collapsed;
        AdminPanel.Visibility = Visibility.Collapsed;
        ResetPanel.Visibility = Visibility.Visible;
        ModalActionButton.Visibility = Visibility.Collapsed;
        ModalTitle.Text = "安全重置 AI 管理员";
        ResetConfirmBox.Text = string.Empty;
        ResetErrorText.Text = string.Empty;
    }

    private void CancelReset_Click(object sender, RoutedEventArgs e) => OpenAdmin_Click(sender, e);

    private void ShowAdminPassword_Changed(object sender, RoutedEventArgs e)
    {
        var show = ShowAdminPasswordBox.IsChecked == true;
        if (show)
        {
            PasswordVisibleBox.Text = PasswordBox.Password;
            PasswordConfirmVisibleBox.Text = PasswordConfirmBox.Password;
        }
        else
        {
            PasswordBox.Password = PasswordVisibleBox.Text;
            PasswordConfirmBox.Password = PasswordConfirmVisibleBox.Text;
        }

        PasswordBox.Visibility = show ? Visibility.Collapsed : Visibility.Visible;
        PasswordVisibleBox.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        PasswordConfirmBox.Visibility = show ? Visibility.Collapsed : Visibility.Visible;
        PasswordConfirmVisibleBox.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
    }

    private string EnteredAdminPassword() =>
        ShowAdminPasswordBox.IsChecked == true ? PasswordVisibleBox.Text : PasswordBox.Password;

    private string EnteredAdminPasswordConfirmation() =>
        ShowAdminPasswordBox.IsChecked == true ? PasswordConfirmVisibleBox.Text : PasswordConfirmBox.Password;

    private async void ConfirmReset_Click(object sender, RoutedEventArgs e)
    {
        if (!string.Equals(ResetConfirmBox.Text.Trim(), "重置", StringComparison.Ordinal))
        {
            ResetErrorText.Text = "请输入“重置”两个字后再继续。";
            return;
        }

        try
        {
            await AuthService.ResetAsync();
            _adminUnlocked = false;
            Log("AI 管理员账户已安全重置；AI 接口、加密密钥和清理配置均已保留。");
            OpenAdmin_Click(sender, e);
        }
        catch (Exception ex)
        {
            ResetErrorText.Text = "重置未完成：" + SafeError(ex.Message);
        }
    }

    private async void ModalAction_Click(object sender, RoutedEventArgs e)
    {
        if (!_adminUnlocked)
        {
            try
            {
                var accepted = false;
                if (_creatingAccount)
                {
                    if (EnteredAdminPassword() != EnteredAdminPasswordConfirmation()) throw new ArgumentException("两次输入的密码不一致。");
                    await AuthService.CreateAsync(UsernameBox.Text, EnteredAdminPassword());
                    accepted = true;
                }
                else accepted = await AuthService.VerifyAsync(UsernameBox.Text, EnteredAdminPassword());
                if (!accepted) { LoginError.Text = "用户名或密码不正确。"; return; }
                await ShowAdminAsync();
            }
            catch (Exception ex) { LoginError.Text = ex.Message; }
            return;
        }

        try
        {
            await SecureSettingsStore.SaveAsync(EndpointBox.Text, ModelBox.Text, ApiKeyBox.Password, AiEnabledBox.IsChecked == true, AutoReviewBox.IsChecked == true, GetSelectedAuthMode());
            Log("AI 设置已安全保存，API Key 未写入日志。");
            ModalOverlay.Visibility = Visibility.Collapsed;
        }
        catch (Exception ex) { AdminError.Text = ex.Message; }
    }

    private async void TestAi_Click(object sender, RoutedEventArgs e)
    {
        _aiRequestCts?.Cancel();
        _aiRequestCts?.Dispose();
        _aiRequestCts = new CancellationTokenSource(TimeSpan.FromSeconds(65));
        TestAiButton.IsEnabled = false;
        TestAiButton.Content = "正在验证并启用…";
        AdminError.Text = string.Empty;
        AiConnectionStatusText.Foreground = (System.Windows.Media.Brush)FindResource("Muted");
        AiConnectionStatusText.Text = "正在安全连接接口，不会发送检测结果。";
        try
        {
            _ = await AiService.TestConnectionAsync(
                EndpointBox.Text,
                ModelBox.Text,
                ApiKeyBox.Password,
                _aiRequestCts.Token,
                GetSelectedAuthMode());
            await SecureSettingsStore.SaveAsync(
                EndpointBox.Text,
                ModelBox.Text,
                ApiKeyBox.Password,
                true,
                AutoReviewBox.IsChecked == true,
                GetSelectedAuthMode());
            AiEnabledBox.IsChecked = true;
            ApiKeyBox.Password = string.Empty;
            AiConnectionStatusText.Text = "连接成功，Key 已加密保存，AI 已启用。现在可以直接打开“随时问 AI”。";
            AiConnectionStatusText.Foreground = (System.Windows.Media.Brush)FindResource("Mint");
            AiConfigStateText.Text = "配置有效 · 接口、模型和 Key 已验证 · AI 已启用";
            AiConfigStateText.Foreground = (System.Windows.Media.Brush)FindResource("Mint");
            Log("AI 接口验证成功，配置已安全保存并启用。");
        }
        catch (OperationCanceledException)
        {
            AiConnectionStatusText.Text = string.Empty;
            AdminError.Text = "连接测试已取消或超时。请检查网络后重试。";
        }
        catch (Exception ex)
        {
            AiConnectionStatusText.Text = string.Empty;
            AdminError.Text = SafeError(ex.Message);
            Log("AI 接口连接测试失败；未记录密钥或接口返回内容。");
        }
        finally
        {
            TestAiButton.IsEnabled = true;
            TestAiButton.Content = "测试、保存并启用 AI";
        }
    }

    private void AiProviderPreset_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string provider }) return;
        var focusKey = true;
        switch (provider)
        {
            case "deepseek":
                EndpointBox.Text = "https://api.deepseek.com";
                ModelBox.Text = "deepseek-v4-flash";
                BearerAuthBox.IsChecked = true;
                AiConfigStateText.Text = "DeepSeek 官方兼容接口 · deepseek-v4-flash · Bearer。请使用 DeepSeek 开放平台 Key。";
                break;
            case "glm":
                EndpointBox.Text = "https://open.bigmodel.cn/api/paas/v4";
                ModelBox.Text = "glm-5.2";
                BearerAuthBox.IsChecked = true;
                AiConfigStateText.Text = "智谱官方兼容接口 · glm-5.2 · Bearer。请使用智谱开放平台 Key。";
                break;
            case "kimi":
                EndpointBox.Text = "https://api.moonshot.cn/v1";
                ModelBox.Text = "kimi-k2.6";
                BearerAuthBox.IsChecked = true;
                AiConfigStateText.Text = "Kimi 国内官方兼容接口 · kimi-k2.6 · Bearer。请使用 Kimi 开放平台 Key。";
                break;
            case "openai":
                EndpointBox.Text = "https://api.openai.com/v1";
                ModelBox.Text = "gpt-5.6-sol";
                BearerAuthBox.IsChecked = true;
                AiConfigStateText.Text = "OpenAI 官方兼容接口 · gpt-5.6-sol · Bearer。请使用 OpenAI Platform Key。";
                break;
            case "gemini":
                EndpointBox.Text = "https://generativelanguage.googleapis.com/v1beta/openai";
                ModelBox.Text = "gemini-3.6-flash";
                BearerAuthBox.IsChecked = true;
                AiConfigStateText.Text = "Google Gemini 官方 OpenAI 兼容层 · gemini-3.6-flash · Bearer。请使用 Google AI Studio Key。";
                break;
            case "claude":
                EndpointBox.Text = "https://api.anthropic.com/v1";
                ModelBox.Text = "claude-opus-4-6";
                BearerAuthBox.IsChecked = true;
                AiConfigStateText.Text = "Claude 官方 OpenAI 兼容层 · claude-opus-4-6 · Bearer。官方说明该兼容层主要用于测试与比较；CleanPilot 的普通问答可以使用。";
                break;
            default:
                AiConfigStateText.Text = "通用模式已就绪：填写任意 OpenAI 兼容地址、模型 ID、鉴权方式和对应 Key。官方示例不会限制你的选择。";
                focusKey = false;
                break;
        }
        AiConfigStateText.Foreground = (System.Windows.Media.Brush)FindResource("Accent");
        if (focusKey) ApiKeyBox.Focus(); else EndpointBox.Focus();
    }

    private async void RemoveApiKey_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show("确认移除已保存的 API Key？AI 会同时关闭，但扫描、清理和防护功能不受影响。", "移除 API Key", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
            return;
        try
        {
            _aiRequestCts?.Cancel();
            await SecureSettingsStore.RemoveApiKeyAsync();
            ApiKeyBox.Password = string.Empty;
            AiEnabledBox.IsChecked = false;
            AutoReviewBox.IsChecked = false;
            AiConnectionStatusText.Text = "API Key 已移除，AI 功能已关闭。";
            AdminError.Text = string.Empty;
            Log("已移除加密 API Key 并关闭 AI；本地功能不受影响。");
        }
        catch (Exception ex)
        {
            AdminError.Text = SafeError(ex.Message);
        }
    }

    private async Task ShowAdminAsync()
    {
        _adminUnlocked = true;
        ModalTitle.Text = "AI 接入与密钥保险箱";
        LoginPanel.Visibility = Visibility.Collapsed;
        ResetPanel.Visibility = Visibility.Collapsed;
        AdminPanel.Visibility = Visibility.Visible;
        ModalActionButton.Visibility = Visibility.Visible;
        ModalActionButton.Content = "安全保存";
        AdminError.Text = string.Empty;
        AiConnectionStatusText.Text = string.Empty;
        var settings = await SecureSettingsStore.LoadAsync();
        if (settings is null) return;
        EndpointBox.Text = settings.Endpoint;
        ModelBox.Text = settings.Model;
        AiEnabledBox.IsChecked = settings.Enabled;
        AutoReviewBox.IsChecked = settings.AutoReview;
        ApiKeyBox.Password = string.Empty;
        AiConnectionStatusText.Text = string.IsNullOrWhiteSpace(settings.ProtectedApiKey)
            ? "尚未保存 API Key。"
            : settings.Enabled
                ? "已保存加密密钥，AI 当前已启用；Key 输入框留空会继续使用它。"
                : "已保存加密密钥，但 AI 当前未启用。请先确认供应商和模型，再点击“测试、保存并启用 AI”。";
        var authMode = SecureSettingsStore.ValidateAuthMode(settings.AuthMode);
        BearerAuthBox.IsChecked = authMode == "Bearer";
        ApiKeyAuthBox.IsChecked = authMode == "api-key";
        XApiKeyAuthBox.IsChecked = authMode == "x-api-key";
        try
        {
            SecureSettingsStore.ValidateProviderPair(SecureSettingsStore.ValidateEndpoint(settings.Endpoint), settings.Model);
            AiConfigStateText.Text = settings.Enabled
                ? "配置状态正常 · AI 已启用"
                : "Key 已保存 · AI 尚未启用";
            AiConfigStateText.Foreground = (System.Windows.Media.Brush)FindResource(settings.Enabled ? "Mint" : "Amber");
        }
        catch (ArgumentException ex)
        {
            AiConfigStateText.Text = "需要修正：" + ex.Message;
            AiConfigStateText.Foreground = new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(236, 160, 173));
        }
    }

    private string GetSelectedAuthMode() =>
        ApiKeyAuthBox.IsChecked == true ? "api-key" :
        XApiKeyAuthBox.IsChecked == true ? "x-api-key" :
        "Bearer";

    private void SetBusy(bool busy, string caption)
    {
        ScanButton.IsEnabled = !busy;
        CleanButton.IsEnabled = !busy && _findings.Any(x => x.IsConfirmedTarget);
        ScanButton.Content = caption;
    }

    private void Log(string message)
    {
        LogBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {message}{Environment.NewLine}");
        LogBox.ScrollToEnd();
    }

    private static string SafeError(string message)
    {
        if (message.Contains("Bearer", StringComparison.OrdinalIgnoreCase) || message.Contains("sk-", StringComparison.OrdinalIgnoreCase)) return "接口返回了包含敏感内容的错误，详细信息已隐藏。";
        return message.Length > 240 ? message[..240] + "…" : message;
    }
}
