using GuardianCleaner.Windows.Models;

namespace GuardianCleaner.Windows.Services;

internal static class RuleSafety
{
    private static readonly HashSet<string> BlockedTerms = new(StringComparer.OrdinalIgnoreCase)
    {
        "app", "apps", "program", "programs", "software", "update", "updater", "service", "windows", "microsoft"
    };

    internal static CleanupRule NormalizeAndValidate(CleanupRule input)
    {
        var rule = input.Clone();
        rule.Id = string.IsNullOrWhiteSpace(rule.Id) ? Guid.NewGuid().ToString("N") : rule.Id.Trim();
        rule.Name = rule.Name.Trim();
        rule.Publisher = rule.Publisher.Trim();
        rule.Source = string.IsNullOrWhiteSpace(rule.Source) ? "用户添加" : rule.Source.Trim();
        if (rule.Name.Length is < 2 or > 80) throw new ArgumentException("规则名称需要 2–80 个字符。");

        rule.Directories = rule.Directories.Where(x => !string.IsNullOrWhiteSpace(x)).Select(ValidateDirectory).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        rule.Files = rule.Files.Where(x => !string.IsNullOrWhiteSpace(x)).Select(ValidateFile).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        rule.RegistryKeys = rule.RegistryKeys.Where(x => !string.IsNullOrWhiteSpace(x.SubKey)).Select(ValidateRegistry).DistinctBy(x => $"{x.Hive}|{x.SubKey}", StringComparer.OrdinalIgnoreCase).ToList();
        rule.MatchTerms = rule.MatchTerms.Select(x => x.Trim()).Where(x => x.Length >= 2 && !BlockedTerms.Contains(x)).Distinct(StringComparer.OrdinalIgnoreCase).Take(30).ToList();
        rule.ServiceNames = rule.ServiceNames.Select(x => x.Trim()).Where(IsSafeIdentifier).Distinct(StringComparer.OrdinalIgnoreCase).Take(30).ToList();
        rule.RunValueNames = rule.RunValueNames.Select(x => x.Trim()).Where(x => x.Length is > 1 and <= 160).Distinct(StringComparer.OrdinalIgnoreCase).Take(30).ToList();

        if (rule.Directories.Count == 0 && rule.Files.Count == 0 && rule.RegistryKeys.Count == 0 && rule.MatchTerms.Count == 0 && rule.ServiceNames.Count == 0 && rule.RunValueNames.Count == 0)
            throw new ArgumentException("规则至少需要一个目录、文件、注册表项或识别关键词。");
        return rule;
    }

    internal static string ValidateDirectory(string rawPath)
    {
        var expanded = Environment.ExpandEnvironmentVariables(rawPath.Trim().Trim('"'));
        if (!Path.IsPathFullyQualified(expanded)) throw new ArgumentException($"目录必须是完整路径：{rawPath}");
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(expanded));
        var root = Path.TrimEndingDirectorySeparator(Path.GetPathRoot(full) ?? string.Empty);
        if (string.Equals(full, root, StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("不能把磁盘根目录加入清理名单。");

        var windows = Path.TrimEndingDirectorySeparator(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        if (IsSameOrInside(full, windows)) throw new ArgumentException("Windows 系统目录不能加入清理名单。");

        var profile = Path.TrimEndingDirectorySeparator(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        var local = Path.TrimEndingDirectorySeparator(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
        var roaming = Path.TrimEndingDirectorySeparator(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
        if (IsSameOrInside(full, profile) && !IsInside(full, local) && !IsInside(full, roaming))
            throw new ArgumentException("桌面、文档、下载等个人文件目录不能加入清理名单。");

        var protectedRoots = new[]
        {
            profile, local, roaming,
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
        }.Where(x => !string.IsNullOrWhiteSpace(x)).Select(Path.TrimEndingDirectorySeparator);
        if (protectedRoots.Any(x => string.Equals(full, x, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException("不能把系统或用户数据的顶级目录加入清理名单。");

        var relative = Path.GetRelativePath(root + Path.DirectorySeparatorChar, full);
        if (relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Length < 2 &&
            !new[] { local, roaming }.Any(x => IsInside(full, x)))
            throw new ArgumentException("自定义磁盘路径至少需要两级目录，例如 D:\\Apps\\软件名。");
        return full;
    }

    internal static RuleRegistryEntry ValidateRegistry(RuleRegistryEntry entry)
    {
        var subKey = entry.SubKey.Trim().TrimStart('\\').TrimEnd('\\');
        if (!subKey.StartsWith("Software\\", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("注册表范围只允许 HKCU/HKLM 的 Software 分支。");
        var blocked = new[] { "Software", "Software\\Microsoft", "Software\\Classes", "Software\\WOW6432Node" };
        if (blocked.Any(x => string.Equals(subKey, x, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException("注册表规则范围过大，必须指向具体软件子项。");
        return new RuleRegistryEntry { Hive = entry.Hive, SubKey = subKey };
    }

    internal static string ValidateFile(string rawPath)
    {
        var expanded = Environment.ExpandEnvironmentVariables(rawPath.Trim().Trim('"'));
        if (!Path.IsPathFullyQualified(expanded)) throw new ArgumentException($"文件必须是完整路径：{rawPath}");
        var full = Path.GetFullPath(expanded);
        var parent = Path.GetDirectoryName(full);
        if (string.IsNullOrWhiteSpace(parent) || string.IsNullOrWhiteSpace(Path.GetFileName(full)))
            throw new ArgumentException($"文件路径不完整：{rawPath}");
        _ = ValidateDirectory(parent);
        return full;
    }

    private static bool IsSafeIdentifier(string value) => value.Length is > 1 and <= 128 && value.All(c => char.IsLetterOrDigit(c) || c is '_' or '-' or '.');
    private static bool IsInside(string candidate, string root) => !string.IsNullOrWhiteSpace(root) && ScannerService.IsInside(candidate, root);
    private static bool IsSameOrInside(string candidate, string root) => !string.IsNullOrWhiteSpace(root) && (string.Equals(candidate, root, StringComparison.OrdinalIgnoreCase) || IsInside(candidate, root));
}
