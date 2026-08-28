using System.Diagnostics;
using System.Runtime.InteropServices;
using GuardianCleaner.Windows.Models;
using Microsoft.Win32;

namespace GuardianCleaner.Windows.Services;

internal static class ScannerService
{
    internal static Task<IReadOnlyList<Finding>> ScanAsync(CancellationToken cancellationToken = default) =>
        Task.Run(() => Scan(cancellationToken), cancellationToken);

    private static IReadOnlyList<Finding> Scan(CancellationToken cancellationToken)
    {
        var findings = new List<Finding>();
        var directories = TargetCatalog.GetDirectoryTargets();
        var files = TargetCatalog.GetFileTargets();

        foreach (var target in directories)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!Directory.Exists(target.Path)) continue;
            findings.Add(new(
                target.Id, "软件残留", "目录", target.Category, target.Label,
                $"{target.Path}  ·  {GetDirectorySize(target.Path)}",
                "这是目标软件留下的程序或数据目录，不等于电脑已中毒。"));
        }

        foreach (var target in files)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!File.Exists(target.Path)) continue;
            var size = new FileInfo(target.Path).Length;
            findings.Add(new(
                target.Id, "软件残留", "文件", target.Category, target.Label,
                $"{target.Path}  ·  {size:N0} B",
                "这是目标软件留下的单个文件；程序会精确删除它，不会清理同目录中的其他文件。"));
        }

        foreach (var target in TargetCatalog.GetRegistryTargets())
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!RegistryTools.Exists(target)) continue;
            var hive = target.Hive == RegistryHiveKind.CurrentUser ? "HKCU" : "HKLM";
            findings.Add(new(
                target.Id, "配置残留", "注册表", target.Category, target.Label,
                $@"{hive}\{target.SubKey}",
                "这是软件设置记录，通常几乎不占空间，也不等于安全威胁。"));
        }

        ScanRunEntries(findings);
        ScanServices(findings);
        ScanProcesses(findings, directories, files);
        ScanScheduledTasks(findings);

        return findings
            .GroupBy(x => $"{x.Type}|{x.Name}|{x.Detail}", StringComparer.OrdinalIgnoreCase)
            .Select(x => x.First())
            .OrderBy(x => x.Severity)
            .ThenBy(x => x.Type)
            .ToArray();
    }

    private static void ScanRunEntries(List<Finding> findings)
    {
        var locations = new[]
        {
            (RegistryHiveKind.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            (RegistryHiveKind.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            (RegistryHiveKind.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")
        };

        foreach (var (hive, path) in locations)
        {
            foreach (var view in Environment.Is64BitOperatingSystem
                         ? new[] { RegistryView.Registry64, RegistryView.Registry32 }
                         : new[] { RegistryView.Registry32 })
            {
                try
                {
                    using var baseKey = RegistryTools.OpenBase(hive, view);
                    using var key = baseKey.OpenSubKey(path, false);
                    if (key is null) continue;
                    foreach (var valueName in key.GetValueNames())
                    {
                        var value = key.GetValue(valueName)?.ToString() ?? string.Empty;
                        var match = TargetCatalog.RunValueNames.Any(x => x.Equals(valueName, StringComparison.OrdinalIgnoreCase)) ||
                                    TargetCatalog.Markers.Any(x => value.Contains(x, StringComparison.OrdinalIgnoreCase));
                        if (match)
                        {
                            findings.Add(new(
                                $"run.{hive}.{valueName}", "建议确认", "启动项", "持久化", valueName,
                                value, "它会在登录 Windows 时运行；先核对目标程序是否仍然存在。"));
                            continue;
                        }

                        var executable = ExtractExecutable(value);
                        if (hive != RegistryHiveKind.CurrentUser || executable is null || !IsUserWritableLocation(executable) || HasEmbeddedSignature(executable)) continue;
                        findings.Add(new(
                            $"audit.run.{valueName}", "需要了解", "启动项审查", "其他软件", valueName,
                            value, "它从用户目录自动启动，并且没有可读取的数字签名。这不等于恶意软件，建议先核对软件来源；自动清理不会处理它。", false));
                    }
                }
                catch { }
            }
        }
    }

    private static void ScanServices(List<Finding> findings)
    {
        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", false);
            if (services is null) return;
            foreach (var name in services.GetSubKeyNames())
            {
                using var service = services.OpenSubKey(name, false);
                var imagePath = service?.GetValue("ImagePath")?.ToString() ?? string.Empty;
                var match = TargetCatalog.ServiceNames.Any(x => x.Equals(name, StringComparison.OrdinalIgnoreCase)) ||
                            TargetCatalog.Markers.Any(x => imagePath.Contains(x, StringComparison.OrdinalIgnoreCase));
                if (!match) continue;
                findings.Add(new(
                    $"service.{name}", "建议处理", "服务", "持久化", name,
                    imagePath, "这是后台服务；如果属于已删除的软件，通常可以一并处理。"));
            }
        }
        catch { }
    }

    private static void ScanProcesses(List<Finding> findings, IReadOnlyList<DirectoryTarget> targets, IReadOnlyList<FileTarget> files)
    {
        foreach (var process in Process.GetProcesses())
        {
            try
            {
                var path = process.MainModule?.FileName;
                if (string.IsNullOrWhiteSpace(path)) continue;
                var target = targets.FirstOrDefault(x => IsInside(path, x.Path));
                var file = files.FirstOrDefault(x => IsSamePath(path, x.Path));
                if (target is null && file is null) continue;
                findings.Add(new(
                    $"process.{process.Id}", "正在运行", "进程", target?.Category ?? file!.Category,
                    $"{process.ProcessName} · PID {process.Id}", path,
                    "相关程序当前正在运行，但“正在运行”本身不是病毒结论。"));
            }
            catch { }
            finally { process.Dispose(); }
        }
    }

    private static void ScanScheduledTasks(List<Finding> findings)
    {
        object? serviceObject = null;
        try
        {
            var type = Type.GetTypeFromProgID("Schedule.Service");
            if (type is null) return;
            serviceObject = Activator.CreateInstance(type);
            dynamic service = serviceObject!;
            service.Connect();
            ScanTaskFolder(service.GetFolder("\\"), findings);
        }
        catch { }
        finally
        {
            if (serviceObject is not null && Marshal.IsComObject(serviceObject))
                Marshal.FinalReleaseComObject(serviceObject);
        }
    }

    private static void ScanTaskFolder(dynamic folder, List<Finding> findings)
    {
        try
        {
            foreach (dynamic task in folder.GetTasks(1))
            {
                var actionText = string.Empty;
                try
                {
                    foreach (dynamic action in task.Definition.Actions)
                    {
                        try { actionText += $" {action.Path} {action.Arguments}"; }
                        catch { actionText += $" {action}"; }
                    }
                }
                catch { }

                var taskIdentity = $"{task.Name} {task.Path} {actionText}";
                if (!TargetCatalog.Markers.Any(x => taskIdentity.Contains(x, StringComparison.OrdinalIgnoreCase)))
                    continue;
                findings.Add(new(
                    $"task.{task.Path}", "建议确认", "计划任务", "持久化", (string)task.Name,
                    $"{task.Path} ·{actionText}",
                    "它可能按时间或登录事件运行更新程序，需要核对实际执行目标。"));
            }

            foreach (dynamic child in folder.GetFolders(0)) ScanTaskFolder(child, findings);
        }
        catch { }
    }

    internal static bool IsInside(string candidate, string root)
    {
        try
        {
            var fullCandidate = Path.GetFullPath(candidate);
            var fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar;
            return fullCandidate.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    internal static bool IsSamePath(string left, string right)
    {
        try { return string.Equals(Path.GetFullPath(left), Path.GetFullPath(right), StringComparison.OrdinalIgnoreCase); }
        catch { return false; }
    }

    internal static string? ExtractExecutable(string command)
    {
        try
        {
            var text = Environment.ExpandEnvironmentVariables(command.Trim());
            string candidate;
            if (text.StartsWith('"'))
            {
                var end = text.IndexOf('"', 1);
                if (end < 2) return null;
                candidate = text[1..end];
            }
            else
            {
                var exe = text.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
                if (exe < 0) return null;
                candidate = text[..(exe + 4)];
            }
            return File.Exists(candidate) ? Path.GetFullPath(candidate) : null;
        }
        catch { return null; }
    }

    private static bool IsUserWritableLocation(string path)
    {
        var roots = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Path.GetTempPath()
        };
        return roots.Any(root => !string.IsNullOrWhiteSpace(root) && IsInside(path, root));
    }

    internal static bool HasEmbeddedSignature(string path)
    {
        var fileInfo = new WinTrustFileInfo(path);
        var filePointer = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(fileInfo, filePointer, false);
            var data = new WinTrustData(filePointer);
            var action = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
            return WinVerifyTrust(IntPtr.Zero, ref action, ref data) == 0;
        }
        catch { return false; }
        finally { Marshal.FreeHGlobal(filePointer); }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        internal int Size;
        [MarshalAs(UnmanagedType.LPWStr)] internal string FilePath;
        internal IntPtr FileHandle;
        internal IntPtr KnownSubject;
        internal WinTrustFileInfo(string path)
        {
            Size = Marshal.SizeOf<WinTrustFileInfo>();
            FilePath = path;
            FileHandle = IntPtr.Zero;
            KnownSubject = IntPtr.Zero;
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        internal int Size;
        internal IntPtr PolicyCallbackData;
        internal IntPtr SipClientData;
        internal int UiChoice;
        internal int RevocationChecks;
        internal int UnionChoice;
        internal IntPtr FileInfo;
        internal int StateAction;
        internal IntPtr StateData;
        internal IntPtr UrlReference;
        internal int ProviderFlags;
        internal int UiContext;
        internal WinTrustData(IntPtr fileInfo)
        {
            Size = Marshal.SizeOf<WinTrustData>();
            PolicyCallbackData = IntPtr.Zero;
            SipClientData = IntPtr.Zero;
            UiChoice = 2;
            RevocationChecks = 0;
            UnionChoice = 1;
            FileInfo = fileInfo;
            StateAction = 0;
            StateData = IntPtr.Zero;
            UrlReference = IntPtr.Zero;
            ProviderFlags = 0x1000;
            UiContext = 0;
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true, SetLastError = false)]
    private static extern int WinVerifyTrust(IntPtr windowHandle, ref Guid actionId, ref WinTrustData trustData);

    private static string GetDirectorySize(string path)
    {
        try
        {
            long total = 0;
            var count = 0;
            foreach (var file in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
            {
                if (++count > 50_000) return "大于 50,000 个文件";
                try { total += new FileInfo(file).Length; } catch { }
            }
            return total >= 1_073_741_824
                ? $"{total / 1_073_741_824d:N2} GB"
                : $"{total / 1_048_576d:N1} MB";
        }
        catch { return "大小未知"; }
    }
}
