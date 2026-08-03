using System.Security.Cryptography;
using System.Text.Json;
using GuardianCleaner.Windows.Models;

namespace GuardianCleaner.Windows.Services;

internal static class AuthService
{
    private const int Iterations = 210_000;
    internal static bool HasAccount => File.Exists(AppPaths.AuthFile);

    internal static async Task CreateAsync(string username, string password)
    {
        if (HasAccount) throw new InvalidOperationException("管理员账户已经存在。");
        Validate(username, password);
        var salt = RandomNumberGenerator.GetBytes(32);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, 32);
        var record = new AuthRecord(1, username.Trim(), Convert.ToBase64String(salt), Convert.ToBase64String(hash), Iterations, DateTimeOffset.Now);
        AppPaths.EnsureDataDirectory();
        var temporary = AppPaths.AuthFile + ".tmp";
        await File.WriteAllTextAsync(temporary, JsonSerializer.Serialize(record));
        File.Move(temporary, AppPaths.AuthFile, false);
        try { if (File.Exists(AppPaths.AuthResetMarkerFile)) File.Delete(AppPaths.AuthResetMarkerFile); } catch { }
    }

    internal static async Task<bool> VerifyAsync(string username, string password)
    {
        try
        {
            var json = await File.ReadAllTextAsync(AppPaths.AuthFile);
            var record = JsonSerializer.Deserialize<AuthRecord>(json) ?? throw new InvalidDataException();
            if (!string.Equals(record.Username, username.Trim(), StringComparison.OrdinalIgnoreCase)) return false;
            var expected = Convert.FromBase64String(record.Hash);
            var actual = Rfc2898DeriveBytes.Pbkdf2(password, Convert.FromBase64String(record.Salt), record.Iterations, HashAlgorithmName.SHA256, expected.Length);
            return CryptographicOperations.FixedTimeEquals(expected, actual);
        }
        catch { return false; }
    }

    internal static Task ResetAsync()
    {
        Directory.CreateDirectory(AppPaths.DataDirectory);
        foreach (var path in new[]
        {
            AppPaths.AuthFile,
            AppPaths.AuthFile + ".tmp",
            AppPaths.LegacyAuthFile,
            AppPaths.LegacyAuthFile + ".tmp"
        })
        {
            if (File.Exists(path)) File.Delete(path);
        }

        File.WriteAllText(AppPaths.AuthResetMarkerFile,
            $"CleanPilot administrator account reset at {DateTimeOffset.Now:O}.{Environment.NewLine}" +
            "This marker prevents an obsolete GuardianCleaner account from being migrated again.");
        return Task.CompletedTask;
    }

    private static void Validate(string username, string password)
    {
        if (username.Trim().Length < 2) throw new ArgumentException("用户名至少 2 个字符。");
        if (password.Length < 8) throw new ArgumentException("密码至少 8 个字符。");
    }
}
