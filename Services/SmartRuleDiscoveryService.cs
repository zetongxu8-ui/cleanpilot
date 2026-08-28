using System.Runtime.InteropServices;
using GuardianCleaner.Windows.Models;
using Microsoft.Win32;

namespace GuardianCleaner.Windows.Services;

internal static class SmartRuleDiscoveryService
{
    internal static Task<SmartRuleAnalysisResult> AnalyzeAsync(
        SmartSoftwareSource source,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default) =>
        Task.Run(() => Analyze(source, progress, cancellationToken), cancellationToken);

    private static SmartRuleAnalysisResult Analyze(
        SmartSoftwareSource source,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var evidence = new List<SmartRuleEvidence>();
        var warnings = new List<string>();
        var confirmedDirectories = new List<string>();

        progress?.Report("正在确认程序身份…");
        cancellationToken.ThrowIfCancellationRequested();
        if (!string.IsNullOrWhiteSpace(source.InstallDirectory))
        {
            AddDirectory(evidence, source.InstallDirectory, SmartConfidence.Confirmed,
                "这是你选择的目录，或 Windows 卸载记录明确给出的安装目录。", true);
            if (evidence.LastOrDefault()?.SafetyState != SmartSafetyState.Rejected)
                confirmedDirectories.Add(source.InstallDirectory);
        }
        if (!string.IsNullOrWhiteSpace(source.ExecutablePath))
            AddFile(evidence, source.ExecutablePath, SmartConfidence.Confirmed,
                source.HasDigitalSignature
                    ? "这是已选择程序的主文件，并且存在可读取的数字签名。"
                    : "这是已选择程序的主文件；没有读取到签名不等于它有风险。", true);

        AddKeyword(evidence, source.Name, "来自程序产品名称，用于识别同一软件的运行项。", true);
        if (!string.IsNullOrWhiteSpace(source.ExecutablePath))
            AddKeyword(evidence, Path.GetFileNameWithoutExtension(source.ExecutablePath), "来自已确认 EXE 的文件名。", true);

        progress?.Report("正在读取卸载记录…");
        foreach (var entry in source.UninstallEntries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            AddRegistry(evidence, entry, SmartConfidence.Confirmed, "这是 Windows 为该软件登记的卸载记录。", true);
        }
        if (source.Kind == SmartSoftwareSourceKind.InstalledSoftware || source.UninstallEntries.Count > 0)
            warnings.Add("Windows 仍有这款软件的安装记录。向导只生成待确认规则，不会立即删除它。");

        progress?.Report("正在检查登录启动项…");
        ScanRunEntries(evidence, confirmedDirectories, warnings, cancellationToken);

        progress?.Report("正在检查后台服务…");
        ScanServices(evidence, confirmedDirectories, warnings, cancellationToken);

        progress?.Report("正在检查计划任务…");
        ScanScheduledTasks(evidence, confirmedDirectories, warnings, cancellationToken);

        progress?.Report("正在检查限定的用户数据目录…");
        ScanDataDirectories(evidence, source, warnings, cancellationToken);

        var unique = evidence
            .GroupBy(x => $"{x.Kind}|{x.Value}", StringComparer.OrdinalIgnoreCase)
            .Select(x => x.OrderBy(y => y.Confidence).First())
            .OrderBy(x => x.Confidence)
            .ThenBy(x => x.Kind)
            .ThenBy(x => x.DisplayValue, StringComparer.CurrentCultureIgnoreCase)
            .ToList();

        if (unique.All(x => x.SafetyState == SmartSafetyState.Rejected))
            warnings.Add("没有找到可以安全加入规则的范围。你可以返回重新选择，或使用高级手动编辑。");

        progress?.Report("分析完成");
        return new SmartRuleAnalysisResult
        {
            Source = source,
            Evidence = unique,
            Warnings = warnings,
            SuggestedName = string.IsNullOrWhiteSpace(source.Name) ? "待确认软件" : source.Name
        };
    }

    private static void ScanRunEntries(List<SmartRuleEvidence> evidence, IReadOnlyList<string> confirmedDirectories, List<string> warnings, CancellationToken cancellationToken)
    {
        var locations = new[]
        {
            (RegistryHiveKind.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            (RegistryHiveKind.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            (RegistryHiveKind.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")
        };
        foreach (var (hive, path) in locations)
        foreach (var view in Environment.Is64BitOperatingSystem ? new[] { RegistryView.Registry64, RegistryView.Registry32 } : new[] { RegistryView.Registry32 })
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var baseKey = RegistryTools.OpenBase(hive, view);
                using var key = baseKey.OpenSubKey(path, false);
                if (key is null) continue;
                foreach (var valueName in key.GetValueNames())
                {
                    var command = key.GetValue(valueName)?.ToString() ?? string.Empty;
                    var executable = ScannerService.ExtractExecutable(command);
                    if (executable is null || !confirmedDirectories.Any(x => ScannerService.IsInside(executable, x))) continue;
                    evidence.Add(CreateEvidence(SmartEvidenceKind.Startup, SmartConfidence.Confirmed, valueName,
                        $"{valueName} · {executable}", "这个登录启动项实际运行的程序位于已确认安装目录内。", true));
                }
            }
            catch (OperationCanceledException) { throw; }
            catch { AddWarning(warnings, "部分登录启动项无法读取，其他证据不受影响。"); }
        }
    }

    private static void ScanServices(List<SmartRuleEvidence> evidence, IReadOnlyList<string> confirmedDirectories, List<string> warnings, CancellationToken cancellationToken)
    {
        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", false);
            if (services is null) return;
            foreach (var name in services.GetSubKeyNames())
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var service = services.OpenSubKey(name, false);
                var command = service?.GetValue("ImagePath")?.ToString() ?? string.Empty;
                var executable = ScannerService.ExtractExecutable(command);
                if (executable is null || !confirmedDirectories.Any(x => ScannerService.IsInside(executable, x))) continue;
                evidence.Add(CreateEvidence(SmartEvidenceKind.Service, SmartConfidence.Confirmed, name,
                    $"{name} · {executable}", "这个服务的执行文件位于已确认安装目录内。", true));
            }
        }
        catch (OperationCanceledException) { throw; }
        catch { AddWarning(warnings, "部分后台服务无法读取，向导已跳过这些项目。"); }
    }

    private static void ScanScheduledTasks(List<SmartRuleEvidence> evidence, IReadOnlyList<string> confirmedDirectories, List<string> warnings, CancellationToken cancellationToken)
    {
        object? serviceObject = null;
        try
        {
            var type = Type.GetTypeFromProgID("Schedule.Service");
            if (type is null) return;
            serviceObject = Activator.CreateInstance(type);
            dynamic service = serviceObject!;
            service.Connect();
            ScanTaskFolder(service.GetFolder("\\"), evidence, confirmedDirectories, cancellationToken);
        }
        catch (OperationCanceledException) { throw; }
        catch { AddWarning(warnings, "部分计划任务无法读取；保存的规则仍会在清理时按执行路径再次核对。"); }
        finally
        {
            if (serviceObject is not null && Marshal.IsComObject(serviceObject)) Marshal.FinalReleaseComObject(serviceObject);
        }
    }

    private static void ScanTaskFolder(dynamic folder, List<SmartRuleEvidence> evidence, IReadOnlyList<string> confirmedDirectories, CancellationToken cancellationToken)
    {
        try
        {
            foreach (dynamic task in folder.GetTasks(1))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var matchedPath = string.Empty;
                try
                {
                    foreach (dynamic action in task.Definition.Actions)
                    {
                        var path = Environment.ExpandEnvironmentVariables(((string?)action.Path ?? string.Empty).Trim().Trim('"'));
                        if (confirmedDirectories.Any(x => ScannerService.IsInside(path, x))) { matchedPath = path; break; }
                    }
                }
                catch (OperationCanceledException) { throw; }
                catch { }
                if (string.IsNullOrWhiteSpace(matchedPath)) continue;
                evidence.Add(CreateEvidence(SmartEvidenceKind.ScheduledTask, SmartConfidence.Confirmed,
                    (string)task.Path, $"{task.Path} · {matchedPath}",
                    "这个任务运行已确认目录内的程序；清理时会再次按执行路径复核。", false, false, SmartSafetyState.Review));
            }
            foreach (dynamic child in folder.GetFolders(0)) ScanTaskFolder(child, evidence, confirmedDirectories, cancellationToken);
        }
        catch (OperationCanceledException) { throw; }
        catch { }
    }

    private static void ScanDataDirectories(List<SmartRuleEvidence> evidence, SmartSoftwareSource source, List<string> warnings, CancellationToken cancellationToken)
    {
        var products = GetIdentityAliases(source.Name);
        var publisher = NormalizeIdentity(source.Publisher);
        if (products.Count == 0) return;
        var roots = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
        }.Where(x => !string.IsNullOrWhiteSpace(x) && Directory.Exists(x)).Distinct(StringComparer.OrdinalIgnoreCase);

        foreach (var root in roots)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                foreach (var directory in Directory.EnumerateDirectories(root).Take(600))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var name = NormalizeIdentity(Path.GetFileName(directory));
                    if (products.Contains(name, StringComparer.OrdinalIgnoreCase))
                        AddDirectory(evidence, directory, SmartConfidence.Reference,
                            "这个用户数据目录的名称与产品名完全一致，但名称匹配不足以证明应删除。", false);
                    if (publisher.Length >= 3 && name == publisher)
                    {
                        try
                        {
                            foreach (var child in Directory.EnumerateDirectories(directory).Take(200))
                            {
                                if (!products.Contains(NormalizeIdentity(Path.GetFileName(child)), StringComparer.OrdinalIgnoreCase)) continue;
                                AddDirectory(evidence, child, SmartConfidence.Likely,
                                    "它位于发布者目录下，并且子目录名称与产品名完全一致。", false);
                            }
                        }
                        catch (OperationCanceledException) { throw; }
                        catch { }
                    }
                }
            }
            catch (OperationCanceledException) { throw; }
            catch { AddWarning(warnings, $"无法完整读取 {Path.GetFileName(root)} 中的一级目录，已保留其他分析结果。"); }
        }
    }

    private static void AddDirectory(List<SmartRuleEvidence> evidence, string path, SmartConfidence confidence, string reason, bool selected)
    {
        try
        {
            var safe = RuleSafety.ValidateDirectory(path);
            evidence.Add(CreateEvidence(SmartEvidenceKind.Directory, confidence, safe, safe, reason, selected,
                true, confidence == SmartConfidence.Confirmed ? SmartSafetyState.Allowed : SmartSafetyState.Review));
        }
        catch (ArgumentException ex)
        {
            evidence.Add(CreateEvidence(SmartEvidenceKind.Directory, confidence, path, path, reason, false, false,
                SmartSafetyState.Rejected, ex.Message));
        }
    }

    private static void AddFile(List<SmartRuleEvidence> evidence, string path, SmartConfidence confidence, string reason, bool selected)
    {
        try
        {
            var safe = RuleSafety.ValidateFile(path);
            evidence.Add(CreateEvidence(SmartEvidenceKind.File, confidence, safe, safe, reason, selected));
        }
        catch (ArgumentException ex)
        {
            evidence.Add(CreateEvidence(SmartEvidenceKind.File, confidence, path, path, reason, false, false,
                SmartSafetyState.Rejected, ex.Message));
        }
    }

    private static void AddRegistry(List<SmartRuleEvidence> evidence, RuleRegistryEntry entry, SmartConfidence confidence, string reason, bool selected)
    {
        try
        {
            var safe = RuleSafety.ValidateRegistry(entry);
            evidence.Add(new SmartRuleEvidence
            {
                Kind = SmartEvidenceKind.Registry,
                Confidence = confidence,
                SafetyState = SmartSafetyState.Allowed,
                Value = safe.ToString(),
                DisplayValue = safe.ToString(),
                Reason = reason,
                RegistryEntry = safe,
                CanSelect = true,
                IsSelected = selected
            });
        }
        catch (ArgumentException ex)
        {
            evidence.Add(new SmartRuleEvidence
            {
                Kind = SmartEvidenceKind.Registry,
                Confidence = confidence,
                SafetyState = SmartSafetyState.Rejected,
                Value = entry.ToString(),
                DisplayValue = entry.ToString(),
                Reason = reason,
                SafetyMessage = ex.Message,
                RegistryEntry = entry,
                CanSelect = false
            });
        }
    }

    private static void AddKeyword(List<SmartRuleEvidence> evidence, string value, string reason, bool selected)
    {
        var normalized = value.Trim();
        if (normalized.Length < 2) return;
        evidence.Add(CreateEvidence(SmartEvidenceKind.Keyword, SmartConfidence.Confirmed, normalized, normalized, reason, selected));
    }

    private static SmartRuleEvidence CreateEvidence(
        SmartEvidenceKind kind,
        SmartConfidence confidence,
        string value,
        string display,
        string reason,
        bool selected,
        bool canSelect = true,
        SmartSafetyState safety = SmartSafetyState.Allowed,
        string safetyMessage = "") => new()
        {
            Kind = kind,
            Confidence = confidence,
            SafetyState = safety,
            Value = value,
            DisplayValue = display,
            Reason = reason,
            SafetyMessage = safetyMessage,
            CanSelect = canSelect,
            IsSelected = selected
        };

    internal static string NormalizeIdentity(string value) =>
        new(value.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant).ToArray());

    internal static IReadOnlyList<string> GetIdentityAliases(string value)
    {
        var aliases = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var full = NormalizeIdentity(value);
        if (IsUsefulIdentity(full)) aliases.Add(full);

        var withoutParentheses = System.Text.RegularExpressions.Regex.Replace(value, @"[（(].*?[）)]", " ");
        var stablePrefix = System.Text.RegularExpressions.Regex.Split(
                withoutParentheses,
                @"\s+(?:版本|version|ver\.?|v)?\s*\d+(?:\.\d+)*|\s+(?:x64|x86|64-bit|32-bit|build)\b",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase)
            .FirstOrDefault() ?? withoutParentheses;
        var stable = NormalizeIdentity(stablePrefix);
        if (IsUsefulIdentity(stable)) aliases.Add(stable);
        return aliases.OrderByDescending(x => x.Length).ToArray();
    }

    private static bool IsUsefulIdentity(string value) =>
        value.Length >= 3 && !new[] { "app", "client", "launcher", "setup", "update", "updater", "software", "program" }
            .Contains(value, StringComparer.OrdinalIgnoreCase);

    private static void AddWarning(List<string> warnings, string message)
    {
        if (!warnings.Contains(message, StringComparer.Ordinal)) warnings.Add(message);
    }
}
