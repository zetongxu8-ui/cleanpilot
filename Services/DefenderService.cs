using System.Diagnostics;
using System.Text.Json;
using GuardianCleaner.Windows.Models;

namespace GuardianCleaner.Windows.Services;

internal static class DefenderService
{
    internal static async Task<DefenderStatus> GetStatusAsync()
    {
        const string command = "$p=Get-MpComputerStatus;[pscustomobject]@{Available=$true;Realtime=$p.RealTimeProtectionEnabled;Pua=($p.PUAProtection -eq 1);Threats=@(Get-MpThreatDetection -ErrorAction SilentlyContinue|?{$_.ActionSuccess-ne $true}).Count;Updated=$p.AntivirusSignatureLastUpdated}|ConvertTo-Json -Compress";
        try
        {
            var output = await RunPowerShellAsync(command);
            using var json = JsonDocument.Parse(output);
            var root = json.RootElement;
            DateTimeOffset? updated = null;
            if (root.TryGetProperty("Updated", out var updateNode) && DateTimeOffset.TryParse(updateNode.ToString(), out var parsed)) updated = parsed;
            return new(true, root.GetProperty("Realtime").GetBoolean(), root.GetProperty("Pua").GetBoolean(), root.GetProperty("Threats").GetInt32(), updated);
        }
        catch { return new(false, false, false, 0, null); }
    }

    internal static async Task<int> StartQuickScanAsync()
    {
        try
        {
            await RunPowerShellAsync("Start-MpScan -ScanType QuickScan");
            return 0;
        }
        catch { return 1; }
    }

    private static async Task<string> RunPowerShellAsync(string command)
    {
        using var process = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
            ArgumentList = { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command },
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        }) ?? throw new InvalidOperationException("PowerShell is unavailable.");
        var output = await process.StandardOutput.ReadToEndAsync();
        var error = await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(45));
        if (process.ExitCode != 0) throw new InvalidOperationException(error);
        return output.Trim();
    }
}
