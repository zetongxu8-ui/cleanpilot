using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using GuardianCleaner.Windows.Models;

namespace GuardianCleaner.Windows.Services;

internal static class SoftwareSourceResolver
{
    internal static Task<SmartSoftwareSource> ResolveExecutableAsync(string path, CancellationToken cancellationToken = default) =>
        Task.Run(() => ResolveExecutable(path, SmartSoftwareSourceKind.Executable, cancellationToken), cancellationToken);

    internal static Task<SmartSoftwareSource> ResolveShortcutAsync(string path, CancellationToken cancellationToken = default) =>
        Task.Run(() => ResolveShortcut(path, cancellationToken), cancellationToken);

    internal static Task<IReadOnlyList<SmartSoftwareSource>> ResolveDirectoryAsync(string path, CancellationToken cancellationToken = default) =>
        Task.Run(() => ResolveDirectory(path, cancellationToken), cancellationToken);

    internal static bool HasDigitalSignature(string path) =>
        File.Exists(path) && ScannerService.HasEmbeddedSignature(path);

    private static SmartSoftwareSource ResolveShortcut(string path, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!File.Exists(path) || !path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("请选择有效的 Windows 快捷方式（.lnk）。");

        object? shell = null;
        object? shortcut = null;
        try
        {
            var type = Type.GetTypeFromProgID("WScript.Shell") ?? throw new InvalidOperationException("当前系统无法解析快捷方式。");
            shell = Activator.CreateInstance(type);
            dynamic dynamicShell = shell!;
            shortcut = dynamicShell.CreateShortcut(Path.GetFullPath(path));
            dynamic dynamicShortcut = shortcut;
            var target = Environment.ExpandEnvironmentVariables(((string?)dynamicShortcut.TargetPath ?? string.Empty).Trim().Trim('"'));
            if (!File.Exists(target) || !target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("这个快捷方式没有指向仍然存在的 EXE 程序。");
            return ResolveExecutable(target, SmartSoftwareSourceKind.Shortcut, cancellationToken);
        }
        finally
        {
            if (shortcut is not null && Marshal.IsComObject(shortcut)) Marshal.FinalReleaseComObject(shortcut);
            if (shell is not null && Marshal.IsComObject(shell)) Marshal.FinalReleaseComObject(shell);
        }
    }

    private static IReadOnlyList<SmartSoftwareSource> ResolveDirectory(string path, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var directory = RuleSafety.ValidateDirectory(path);
        if (!Directory.Exists(directory)) throw new DirectoryNotFoundException("选择的安装目录不存在。");

        var candidates = new List<SmartSoftwareSource>();
        try
        {
            foreach (var executable in Directory.EnumerateFiles(directory, "*.exe", SearchOption.TopDirectoryOnly).Take(25))
            {
                cancellationToken.ThrowIfCancellationRequested();
                try { candidates.Add(ResolveExecutable(executable, SmartSoftwareSourceKind.Directory, cancellationToken)); }
                catch { }
            }
        }
        catch (UnauthorizedAccessException) { }

        if (candidates.Count == 0)
        {
            candidates.Add(new SmartSoftwareSource
            {
                Id = CreateId(directory),
                Kind = SmartSoftwareSourceKind.Directory,
                Name = Path.GetFileName(directory),
                InstallDirectory = directory
            });
        }

        return candidates
            .GroupBy(x => $"{x.Name}|{x.Publisher}", StringComparer.OrdinalIgnoreCase)
            .Select(x => x.OrderByDescending(y => y.HasDigitalSignature).First())
            .OrderByDescending(x => x.HasDigitalSignature)
            .ThenBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToArray();
    }

    private static SmartSoftwareSource ResolveExecutable(string path, SmartSoftwareSourceKind kind, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path) || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("请选择仍然存在的 EXE 程序文件。");
        var full = Path.GetFullPath(path);
        var directory = RuleSafety.ValidateDirectory(Path.GetDirectoryName(full) ?? string.Empty);
        var version = FileVersionInfo.GetVersionInfo(full);
        var name = FirstUseful(version.ProductName, version.FileDescription, Path.GetFileNameWithoutExtension(full));
        var publisher = FirstUseful(version.CompanyName);
        return new SmartSoftwareSource
        {
            Id = CreateId(full),
            Kind = kind,
            Name = name,
            Publisher = publisher,
            ExecutablePath = full,
            InstallDirectory = directory,
            HasDigitalSignature = HasDigitalSignature(full)
        };
    }

    private static string FirstUseful(params string?[] values) =>
        values.Select(x => x?.Trim()).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x)) ?? string.Empty;

    private static string CreateId(string identity) =>
        "source." + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity)))[..16].ToLowerInvariant();
}
