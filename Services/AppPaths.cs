namespace GuardianCleaner.Windows.Services;

internal static class AppPaths
{
    internal static readonly string LegacyDataDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "GuardianCleaner");
    internal static readonly string DataDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CleanPilot");
    internal static readonly string AuthFile = Path.Combine(DataDirectory, "admin-account.json");
    internal static readonly string LegacyAuthFile = Path.Combine(LegacyDataDirectory, "admin-account.json");
    internal static readonly string AuthResetMarkerFile = Path.Combine(DataDirectory, "admin-account.reset");
    internal static readonly string AiSettingsFile = Path.Combine(DataDirectory, "ai-settings.json");
    internal static readonly string CleanupRulesFile = Path.Combine(DataDirectory, "cleanup-rules.json");
    internal static readonly string CleanupRulesMigrationFile = Path.Combine(DataDirectory, "cleanup-rules.schema");
    internal static readonly string Mandatory360AugmentFile = Path.Combine(DataDirectory, "cleanup-360-augment.json");

    internal static void EnsureDataDirectory()
    {
        Directory.CreateDirectory(DataDirectory);
        MigrateLegacyData();
        try
        {
            var info = new DirectoryInfo(DataDirectory);
            info.Attributes &= ~FileAttributes.ReadOnly;
        }
        catch { }
    }

    private static void MigrateLegacyData()
    {
        if (!Directory.Exists(LegacyDataDirectory)) return;

        foreach (var fileName in new[]
        {
            "admin-account.json",
            "ai-settings.json",
            "cleanup-rules.json",
            "cleanup-360-augment.json"
        })
        {
            try
            {
                if (string.Equals(fileName, "admin-account.json", StringComparison.OrdinalIgnoreCase) &&
                    File.Exists(AuthResetMarkerFile))
                    continue;

                var source = Path.Combine(LegacyDataDirectory, fileName);
                var destination = Path.Combine(DataDirectory, fileName);
                if (File.Exists(source) && !File.Exists(destination))
                    File.Copy(source, destination, overwrite: false);
            }
            catch
            {
                // A failed migration must never prevent local scanning from starting.
            }
        }
    }
}
