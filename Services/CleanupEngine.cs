using System.Diagnostics;
using System.Runtime.InteropServices;
using GuardianCleaner.Windows.Models;
using Microsoft.Win32;

namespace GuardianCleaner.Windows.Services;

internal static class CleanupEngine
{
    internal static async Task<int> CleanAsync()
    {
        var failures = 0;
        var targets = TargetCatalog.GetDirectoryTargets();
        var fileTargets = TargetCatalog.GetFileTargets();

        foreach (var process in Process.GetProcesses())
        {
            try
            {
                var executable = process.MainModule?.FileName;
                if (executable is null || !(targets.Any(t => ScannerService.IsInside(executable, t.Path)) ||
                    fileTargets.Any(t => ScannerService.IsSamePath(executable, t.Path)))) continue;
                process.Kill(true);
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch { }
            finally { process.Dispose(); }
        }

        foreach (var service in GetMatchedServices())
        {
            await RunFixedProcessAsync("sc.exe", $"stop \"{service}\"");
            await RunFixedProcessAsync("sc.exe", $"delete \"{service}\"");
        }

        failures += DeleteScheduledTasks();
        failures += DeleteRunEntries();

        foreach (var target in TargetCatalog.GetRegistryTargets())
        {
            try
            {
                _ = RuleSafety.ValidateRegistry(new RuleRegistryEntry { Hive = target.Hive, SubKey = target.SubKey });
                RegistryTools.DeleteTree(target);
            }
            catch { failures++; }
        }

        foreach (var target in fileTargets.OrderByDescending(x => x.Path.Length))
        {
            try { DeleteExactFile(target.Path); }
            catch { failures++; }
        }

        foreach (var target in targets.OrderByDescending(x => x.Path.Length))
        {
            try
            {
                var safePath = RuleSafety.ValidateDirectory(target.Path);
                if (Directory.Exists(safePath)) DeleteTreeWithoutFollowingLinks(safePath);
            }
            catch { failures++; }
        }

        return failures == 0 ? 0 : 1;
    }

    internal static void DeleteExactFile(string targetPath)
    {
        var safePath = RuleSafety.ValidateFile(targetPath);
        if (!File.Exists(safePath)) return;
        File.SetAttributes(safePath, FileAttributes.Normal);
        File.Delete(safePath);
    }

    private static IReadOnlyList<string> GetMatchedServices()
    {
        var names = new HashSet<string>(TargetCatalog.ServiceNames, StringComparer.OrdinalIgnoreCase);
        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", false);
            if (services is null) return names.ToArray();
            foreach (var name in services.GetSubKeyNames())
            {
                using var service = services.OpenSubKey(name, false);
                var imagePath = service?.GetValue("ImagePath")?.ToString() ?? string.Empty;
                var executable = ScannerService.ExtractExecutable(imagePath);
                if (executable is not null && (TargetCatalog.GetDirectoryTargets().Any(x => ScannerService.IsInside(executable, x.Path)) ||
                    TargetCatalog.GetFileTargets().Any(x => ScannerService.IsSamePath(executable, x.Path)))) names.Add(name);
            }
        }
        catch { }
        return names.ToArray();
    }

    private static int DeleteRunEntries()
    {
        var failures = 0;
        var locations = new[]
        {
            (RegistryHiveKind.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            (RegistryHiveKind.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            (RegistryHiveKind.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")
        };

        foreach (var (hive, path) in locations)
        foreach (var view in Environment.Is64BitOperatingSystem ? new[] { RegistryView.Registry64, RegistryView.Registry32 } : new[] { RegistryView.Registry32 })
        {
            try
            {
                using var baseKey = RegistryTools.OpenBase(hive, view);
                using var key = baseKey.OpenSubKey(path, true);
                if (key is null) continue;
                foreach (var name in key.GetValueNames())
                {
                    var value = key.GetValue(name)?.ToString() ?? string.Empty;
                    var executable = ScannerService.ExtractExecutable(value);
                    if (TargetCatalog.RunValueNames.Any(x => x.Equals(name, StringComparison.OrdinalIgnoreCase)) ||
                        executable is not null && (TargetCatalog.GetDirectoryTargets().Any(x => ScannerService.IsInside(executable, x.Path)) ||
                        TargetCatalog.GetFileTargets().Any(x => ScannerService.IsSamePath(executable, x.Path))))
                        key.DeleteValue(name, false);
                }
            }
            catch { failures++; }
        }
        return failures;
    }

    private static int DeleteScheduledTasks()
    {
        object? serviceObject = null;
        try
        {
            var type = Type.GetTypeFromProgID("Schedule.Service");
            if (type is null) return 0;
            serviceObject = Activator.CreateInstance(type);
            dynamic service = serviceObject!;
            service.Connect();
            DeleteFromFolder(service.GetFolder("\\"));
            return 0;
        }
        catch { return 1; }
        finally
        {
            if (serviceObject is not null && Marshal.IsComObject(serviceObject)) Marshal.FinalReleaseComObject(serviceObject);
        }
    }

    private static void DeleteFromFolder(dynamic folder)
    {
        var names = new List<string>();
        var targets = TargetCatalog.GetDirectoryTargets();
        var files = TargetCatalog.GetFileTargets();
        foreach (dynamic task in folder.GetTasks(1))
        {
            var belongsToRule = false;
            try
            {
                foreach (dynamic action in task.Definition.Actions)
                {
                    var actionPath = Environment.ExpandEnvironmentVariables(((string?)action.Path ?? string.Empty).Trim().Trim('"'));
                    if (targets.Any(x => ScannerService.IsInside(actionPath, x.Path)) || files.Any(x => ScannerService.IsSamePath(actionPath, x.Path))) belongsToRule = true;
                }
            }
            catch { }
            if (belongsToRule) names.Add((string)task.Name);
        }
        foreach (var name in names) folder.DeleteTask(name, 0);
        foreach (dynamic child in folder.GetFolders(0)) DeleteFromFolder(child);
    }

    private static void DeleteTreeWithoutFollowingLinks(string root)
    {
        var rootInfo = new DirectoryInfo(root);
        if ((rootInfo.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            rootInfo.Delete(false);
            return;
        }
        foreach (var entry in rootInfo.EnumerateFileSystemInfos())
        {
            if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                if (entry is DirectoryInfo linkedDirectory) linkedDirectory.Delete(false);
                else entry.Delete();
                continue;
            }
            if (entry is DirectoryInfo directory) DeleteTreeWithoutFollowingLinks(directory.FullName);
            else
            {
                entry.Attributes &= ~FileAttributes.ReadOnly;
                entry.Delete();
            }
        }
        rootInfo.Attributes &= ~FileAttributes.ReadOnly;
        rootInfo.Delete(false);
    }

    private static async Task RunFixedProcessAsync(string fileName, string arguments)
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true
            });
            if (process is not null) await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
        }
        catch { }
    }
}
