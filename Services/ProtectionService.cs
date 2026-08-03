using Microsoft.Win32;
using System.Diagnostics;

namespace GuardianCleaner.Windows.Services;

internal static class ProtectionService
{
    internal static async Task<int> EnableAsync()
    {
        var failed = false;
        failed |= !await EnableDefenderPuaAsync();
        failed |= !SetDword(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled", "Warn");
        failed |= !SetDword(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Edge", "SmartScreenPuaEnabled", 1);
        failed |= !SetDword(Registry.LocalMachine, @"SOFTWARE\Policies\Google\Chrome", "SafeBrowsingProtectionLevel", 1);
        failed |= !SetDword(Registry.LocalMachine, @"SOFTWARE\Policies\Google\Chrome", "DownloadRestrictions", 1);
        return failed ? 1 : 0;
    }

    private static async Task<bool> EnableDefenderPuaAsync()
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
                ArgumentList = { "-NoProfile", "-NonInteractive", "-Command", "Set-MpPreference -PUAProtection Enabled" },
                UseShellExecute = false,
                CreateNoWindow = true
            });
            if (process is null) return false;
            await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
            return process.ExitCode == 0;
        }
        catch { return false; }
    }

    private static bool SetDword(RegistryKey hive, string path, string name, object value)
    {
        try
        {
            using var key = hive.CreateSubKey(path, true);
            key?.SetValue(name, value, value is int ? RegistryValueKind.DWord : RegistryValueKind.String);
            return key is not null;
        }
        catch { return false; }
    }
}
