namespace GuardianCleaner.Windows.Models;

public sealed record Finding(
    string Id,
    string Severity,
    string Type,
    string Category,
    string Name,
    string Detail,
    string PlainSummary,
    bool IsConfirmedTarget = true);

public sealed record DefenderStatus(
    bool Available,
    bool RealtimeEnabled,
    bool PuaProtectionEnabled,
    int ActiveThreats,
    DateTimeOffset? SignatureUpdated);

public sealed record AiSettings(
    string Endpoint,
    string Model,
    string ProtectedApiKey,
    bool Enabled,
    bool AutoReview,
    DateTimeOffset Updated,
    string KeyOrigin = "",
    string AuthMode = "Bearer");

public sealed record AuthRecord(
    int Version,
    string Username,
    string Salt,
    string Hash,
    int Iterations,
    DateTimeOffset Created);
