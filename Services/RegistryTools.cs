using GuardianCleaner.Windows.Models;
using Microsoft.Win32;

namespace GuardianCleaner.Windows.Services;

internal static class RegistryTools
{
    internal static bool Exists(RegistryTarget target)
    {
        foreach (var view in ViewsFor(target.Hive))
        {
            try
            {
                using var baseKey = OpenBase(target.Hive, view);
                using var key = baseKey.OpenSubKey(target.SubKey, false);
                if (key is not null) return true;
            }
            catch { }
        }
        return false;
    }

    internal static bool DeleteTree(RegistryTarget target)
    {
        var success = true;
        foreach (var view in ViewsFor(target.Hive))
        {
            try
            {
                using var baseKey = OpenBase(target.Hive, view);
                baseKey.DeleteSubKeyTree(target.SubKey, false);
            }
            catch { success = false; }
        }
        return success;
    }

    internal static RegistryKey OpenBase(RegistryHiveKind hive, RegistryView view) => hive switch
    {
        RegistryHiveKind.CurrentUser => RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, view),
        RegistryHiveKind.LocalMachine => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view),
        _ => throw new ArgumentOutOfRangeException(nameof(hive))
    };

    private static RegistryView[] ViewsFor(RegistryHiveKind hive) =>
        Environment.Is64BitOperatingSystem
            ? [RegistryView.Registry64, RegistryView.Registry32]
            : [RegistryView.Registry32];
}
