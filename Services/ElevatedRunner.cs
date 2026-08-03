using System.Diagnostics;

namespace GuardianCleaner.Windows.Services;

internal static class ElevatedRunner
{
    private static readonly HashSet<string> AllowedModes = new(StringComparer.Ordinal)
    {
        "--elevated-clean",
        "--elevated-protect",
        "--elevated-defender-quick"
    };

    internal static async Task<int> RunAsync(string mode)
    {
        if (!AllowedModes.Contains(mode)) throw new ArgumentOutOfRangeException(nameof(mode));

        var executable = Environment.ProcessPath ?? throw new InvalidOperationException("Cannot locate the application executable.");
        using var process = Process.Start(new ProcessStartInfo
        {
            FileName = executable,
            Arguments = mode,
            UseShellExecute = true,
            Verb = "runas",
            WorkingDirectory = AppContext.BaseDirectory
        });

        if (process is null) return 1;
        await process.WaitForExitAsync();
        return process.ExitCode;
    }
}
