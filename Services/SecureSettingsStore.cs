using System.Text.Json;
using GuardianCleaner.Windows.Models;

namespace GuardianCleaner.Windows.Services;

internal static class SecureSettingsStore
{
    internal static async Task<AiSettings?> LoadAsync()
    {
        try
        {
            if (!File.Exists(AppPaths.AiSettingsFile)) return null;
            var settings = JsonSerializer.Deserialize<AiSettings>(await File.ReadAllTextAsync(AppPaths.AiSettingsFile));
            if (settings is null) return null;
            return string.IsNullOrWhiteSpace(settings.KeyOrigin) && !string.IsNullOrWhiteSpace(settings.ProtectedApiKey)
                ? settings with { KeyOrigin = GetOrigin(ValidateEndpoint(settings.Endpoint)) }
                : settings;
        }
        catch { return null; }
    }

    internal static async Task SaveAsync(string endpoint, string model, string apiKey, bool enabled, bool autoReview, string authMode = "Bearer")
    {
        var uri = ValidateEndpoint(endpoint);
        var newOrigin = GetOrigin(uri);
        var cleanModel = ValidateModel(model);
        var cleanAuthMode = ValidateAuthMode(authMode);
        ValidateProviderPair(uri, cleanModel);
        if (!string.IsNullOrWhiteSpace(apiKey)) ValidateApiKey(apiKey);
        var existing = await LoadAsync();
        var existingOrigin = existing is null ? string.Empty :
            string.IsNullOrWhiteSpace(existing.KeyOrigin) ? GetOrigin(ValidateEndpoint(existing.Endpoint)) : existing.KeyOrigin;
        if (string.IsNullOrWhiteSpace(apiKey) && !string.IsNullOrWhiteSpace(existing?.ProtectedApiKey) &&
            !string.Equals(existingOrigin, newOrigin, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("接口域名已改变。为防止旧 API Key 被发送到其他服务器，请重新输入 Key。");
        var protectedKey = string.IsNullOrWhiteSpace(apiKey) ? existing?.ProtectedApiKey ?? string.Empty : DpapiVault.Protect(apiKey.Trim());
        if (enabled && string.IsNullOrWhiteSpace(protectedKey)) throw new ArgumentException("启用 AI 前需要填写 API Key。");
        var keyOrigin = string.IsNullOrWhiteSpace(protectedKey) ? string.Empty :
            string.IsNullOrWhiteSpace(apiKey) ? existingOrigin : newOrigin;
        var settings = new AiSettings(uri.ToString().TrimEnd('/'), cleanModel, protectedKey, enabled, autoReview, DateTimeOffset.Now, keyOrigin, cleanAuthMode);
        AppPaths.EnsureDataDirectory();
        var temporary = AppPaths.AiSettingsFile + ".tmp";
        await File.WriteAllTextAsync(temporary, JsonSerializer.Serialize(settings));
        File.Move(temporary, AppPaths.AiSettingsFile, true);
    }

    internal static async Task RemoveApiKeyAsync()
    {
        var existing = await LoadAsync();
        if (existing is null) return;
        var cleared = existing with
        {
            ProtectedApiKey = string.Empty,
            KeyOrigin = string.Empty,
            Enabled = false,
            AutoReview = false,
            Updated = DateTimeOffset.Now
        };
        AppPaths.EnsureDataDirectory();
        var temporary = AppPaths.AiSettingsFile + ".tmp";
        await File.WriteAllTextAsync(temporary, JsonSerializer.Serialize(cleared));
        File.Move(temporary, AppPaths.AiSettingsFile, true);
    }

    internal static Task ResetAllAsync()
    {
        foreach (var path in new[] { AppPaths.AiSettingsFile, AppPaths.AiSettingsFile + ".tmp" })
        {
            try { if (File.Exists(path)) File.Delete(path); } catch { }
        }
        try
        {
            if (Directory.Exists(AppPaths.DataDirectory))
            {
                foreach (var backup in Directory.GetFiles(AppPaths.DataDirectory, "ai-settings.backup-*.json"))
                    File.Delete(backup);
            }
        }
        catch { }
        return Task.CompletedTask;
    }

    internal static Uri ValidateEndpoint(string endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint) || endpoint.Length > 500) throw new ArgumentException("接口地址不能为空或过长。");
        if (!Uri.TryCreate(endpoint.Trim(), UriKind.Absolute, out var uri)) throw new ArgumentException("接口地址格式不正确。");
        var local = uri.Host is "localhost" or "127.0.0.1" or "::1";
        if (!local && uri.Scheme != Uri.UriSchemeHttps) throw new ArgumentException("公网 AI 接口必须使用 HTTPS。");
        if (local && uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) throw new ArgumentException("本地接口仅支持 HTTP 或 HTTPS。");
        if (!string.IsNullOrEmpty(uri.UserInfo)) throw new ArgumentException("接口地址中不能包含用户名或密码。");
        if (!string.IsNullOrEmpty(uri.Fragment)) throw new ArgumentException("接口地址中不能包含页面片段。");
        if (!string.IsNullOrEmpty(uri.Query))
        {
            if (!uri.AbsolutePath.TrimEnd('/').EndsWith("/chat/completions", StringComparison.OrdinalIgnoreCase) &&
                !uri.AbsolutePath.TrimEnd('/').EndsWith("/responses", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("带查询参数时请填写完整的 /chat/completions 或 /responses 请求地址。");
            if (System.Text.RegularExpressions.Regex.IsMatch(uri.Query, @"(?i)(api[-_]?key|access[-_]?token|secret|password)="))
                throw new ArgumentException("接口地址中不能放置 API Key、Token、密码或其他密钥；请使用下方加密 Key 输入框。");
        }
        return uri;
    }

    internal static string ValidateModel(string model)
    {
        var value = model.Trim();
        if (value.Length is < 1 or > 160) throw new ArgumentException("模型名称不能为空，且不能超过 160 个字符。");
        if (value.Contains('\r') || value.Contains('\n')) throw new ArgumentException("模型名称格式不正确。");
        return value;
    }

    internal static void ValidateProviderPair(Uri endpoint, string model)
    {
        var host = endpoint.Host;
        if (host.Equals("api.openai.com", StringComparison.OrdinalIgnoreCase) &&
            (model.StartsWith("deepseek", StringComparison.OrdinalIgnoreCase) ||
             model.StartsWith("ds-", StringComparison.OrdinalIgnoreCase) ||
             model.StartsWith("glm-", StringComparison.OrdinalIgnoreCase) ||
             model.StartsWith("kimi-", StringComparison.OrdinalIgnoreCase) ||
             model.StartsWith("moonshot-", StringComparison.OrdinalIgnoreCase) ||
             model.StartsWith("gemini-", StringComparison.OrdinalIgnoreCase) ||
             model.StartsWith("claude-", StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException("当前是 OpenAI 官方接口，但模型名称属于其他供应商。请选择对应预设，并重新输入该供应商的 API Key。");

        if (host.Equals("api.deepseek.com", StringComparison.OrdinalIgnoreCase) &&
            !model.StartsWith("deepseek-", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("DeepSeek 官方接口需要使用官方模型 ID，例如 deepseek-v4-flash。当前模型名称无法用于这个接口。");

        if (host.Equals("open.bigmodel.cn", StringComparison.OrdinalIgnoreCase) &&
            !model.StartsWith("glm-", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("智谱官方接口需要使用 GLM 模型 ID，例如 glm-5.2。");

        if ((host.Equals("api.moonshot.cn", StringComparison.OrdinalIgnoreCase) ||
             host.Equals("api.moonshot.ai", StringComparison.OrdinalIgnoreCase)) &&
            !model.StartsWith("kimi-", StringComparison.OrdinalIgnoreCase) &&
            !model.StartsWith("moonshot-", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Kimi 官方接口需要使用 kimi- 或 moonshot- 开头的模型 ID。");

        if (host.Equals("generativelanguage.googleapis.com", StringComparison.OrdinalIgnoreCase) &&
            !model.StartsWith("gemini-", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Google Gemini 官方兼容接口需要使用 gemini- 开头的模型 ID。");

        if (host.Equals("api.anthropic.com", StringComparison.OrdinalIgnoreCase) &&
            !model.StartsWith("claude-", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Claude 官方兼容接口需要使用 claude- 开头的模型 ID。");
    }

    internal static string ValidateAuthMode(string authMode)
    {
        var value = string.IsNullOrWhiteSpace(authMode) ? "Bearer" : authMode.Trim();
        if (value is not ("Bearer" or "api-key" or "x-api-key"))
            throw new ArgumentException("鉴权方式只支持 Bearer、api-key 或 x-api-key。");
        return value;
    }

    internal static void ValidateApiKey(string apiKey)
    {
        var value = apiKey.Trim();
        if (value.Length is < 4 or > 4096) throw new ArgumentException("API Key 长度不正确。");
        if (value.Contains('\r') || value.Contains('\n')) throw new ArgumentException("API Key 中不能包含换行符。");
    }

    internal static string GetOrigin(Uri uri) => uri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
}
