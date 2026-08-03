namespace GuardianCleaner.Windows.Models;

public sealed record DirectoryTarget(string Id, string Category, string Label, string Path);
public sealed record FileTarget(string Id, string Category, string Label, string Path);
public sealed record RegistryTarget(string Id, string Category, string Label, RegistryHiveKind Hive, string SubKey);
public enum RegistryHiveKind { CurrentUser, LocalMachine }
