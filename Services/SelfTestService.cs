namespace GuardianCleaner.Windows.Services;

internal static class SelfTestService
{
    internal static async Task<int> RunAsync()
    {
        try
        {
            var targets = TargetCatalog.GetDirectoryTargets();
            if (targets.Count < 10 || targets.Any(x => !Path.IsPathFullyQualified(x.Path))) return 10;
            if (targets.Select(x => Path.GetFullPath(x.Path)).Distinct(StringComparer.OrdinalIgnoreCase).Count() != targets.Count) return 11;
            var rules = RuleStore.GetAllRules();
            var mandatory360 = rules.SingleOrDefault(x => x.Id == "builtin.360");
            if (mandatory360 is null || !mandatory360.Mandatory || !mandatory360.Enabled) return 13;
            var addRuleProbe = RuleSafety.NormalizeAndValidate(new GuardianCleaner.Windows.Models.CleanupRule
            {
                Name = "自定义软件测试",
                Enabled = true,
                MatchTerms = ["cleanpilot-rule-probe"]
            });
            if (!addRuleProbe.Enabled || addRuleProbe.MatchTerms.Single() != "cleanpilot-rule-probe") return 33;
            var saidunProbe = RuleStore.EnrichKnownResiduals(new GuardianCleaner.Windows.Models.CleanupRule
            {
                Name = "赛盾 VPN", Publisher = "SaiDun VPN", Enabled = true, MatchTerms = ["SaidunN"]
            });
            if (!saidunProbe.Directories.Any(x => x.EndsWith("AppSaidun", StringComparison.OrdinalIgnoreCase)) ||
                !saidunProbe.Files.Any(x => x.EndsWith("赛盾 VPN.ico", StringComparison.OrdinalIgnoreCase))) return 34;
            if (!Path.IsPathFullyQualified(RuleSafety.ValidateFile(saidunProbe.Files.Single()))) return 35;
            var fileProbeDirectory = Path.Combine(Path.GetTempPath(), "CleanPilotFileProbe-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(fileProbeDirectory);
                var targetFile = Path.Combine(fileProbeDirectory, "target.ico");
                var siblingFile = Path.Combine(fileProbeDirectory, "keep.ico");
                await File.WriteAllTextAsync(targetFile, "delete only this file");
                await File.WriteAllTextAsync(siblingFile, "keep sibling");
                CleanupEngine.DeleteExactFile(targetFile);
                if (File.Exists(targetFile) || !File.Exists(siblingFile)) return 36;
            }
            finally
            {
                try { Directory.Delete(fileProbeDirectory, true); } catch { }
            }
            try
            {
                _ = RuleSafety.ValidateDirectory(Path.GetPathRoot(Environment.SystemDirectory)!);
                return 14;
            }
            catch (ArgumentException) { }
            try
            {
                _ = RuleSafety.ValidateRegistry(new GuardianCleaner.Windows.Models.RuleRegistryEntry { Hive = GuardianCleaner.Windows.Models.RegistryHiveKind.LocalMachine, SubKey = @"SYSTEM\CurrentControlSet" });
                return 15;
            }
            catch (ArgumentException) { }

            _ = SecureSettingsStore.ValidateEndpoint("https://api.example.test/v1");
            _ = SecureSettingsStore.ValidateModel("example-model");
            try
            {
                _ = SecureSettingsStore.ValidateEndpoint("http://api.example.test/v1");
                return 12;
            }
            catch (ArgumentException) { }
            try
            {
                SecureSettingsStore.ValidateProviderPair(new Uri("https://api.openai.com/v1"), "ds-V3.1");
                return 25;
            }
            catch (ArgumentException) { }

            if (AiService.ResolveEndpoint("https://api.example.test/v1").AbsolutePath != "/v1/chat/completions") return 16;
            if (AiService.ResolveEndpoint("https://api.example.test/v1/chat/completions").AbsolutePath != "/v1/chat/completions") return 17;
            if (AiService.ResolveEndpoint("https://open.bigmodel.cn/api/paas/v4").AbsolutePath != "/api/paas/v4/chat/completions") return 29;
            if (AiService.ResolveEndpoint("https://api.moonshot.cn/v1").AbsolutePath != "/v1/chat/completions") return 30;
            if (AiService.ResolveEndpoint("https://generativelanguage.googleapis.com/v1beta/openai").AbsolutePath != "/v1beta/openai/chat/completions") return 31;
            if (AiService.ResolveEndpoint("https://api.anthropic.com/v1").AbsolutePath != "/v1/chat/completions") return 32;
            var versionedEndpoint = AiService.ResolveEndpoint("https://api.example.test/openai/deployments/demo/chat/completions?api-version=2026-01-01");
            if (versionedEndpoint.Query != "?api-version=2026-01-01") return 26;
            if (SecureSettingsStore.ValidateAuthMode("api-key") != "api-key" || SecureSettingsStore.ValidateAuthMode("x-api-key") != "x-api-key") return 27;
            using (var authProbe = new HttpClient())
            {
                AiService.ApplyAuthentication(authProbe.DefaultRequestHeaders, "api-key", "test-key");
                if (!authProbe.DefaultRequestHeaders.TryGetValues("api-key", out var values) || values.Single() != "test-key") return 28;
            }
            var responsesEndpoint = AiService.ResolveEndpoint("https://api.example.test/v1/responses");
            if (!AiService.UsesResponsesApi(responsesEndpoint)) return 18;
            if (AiService.ParseResponse("{\"choices\":[{\"message\":{\"content\":\"连接正常\"}}]}", false) != "连接正常") return 19;
            if (AiService.ParseResponse("{\"output\":[{\"content\":[{\"type\":\"output_text\",\"text\":\"说明正常\"}]}]}", true) != "说明正常") return 20;
            var secretProbe = "Bearer abcdefghijklmnop sk-abcdefghijklmnop eyJabcdefghijk.abcdefghijk.abcdefghijk";
            var redactedProbe = AiService.RedactSensitiveText(secretProbe);
            if (redactedProbe.Contains("abcdefghijklmnop", StringComparison.Ordinal) || redactedProbe.Contains("eyJabcdefghijk", StringComparison.Ordinal)) return 24;
            var vaultProbe = "cleanpilot-self-test-" + Guid.NewGuid().ToString("N");
            if (DpapiVault.Unprotect(DpapiVault.Protect(vaultProbe)) != vaultProbe) return 21;
            if (SecureSettingsStore.GetOrigin(new Uri("https://api.example.test/v1")) != "https://api.example.test") return 22;
            var savedAi = await SecureSettingsStore.LoadAsync();
            if (savedAi is { ProtectedApiKey.Length: > 0 })
            {
                try
                {
                    _ = await AiService.TestConnectionAsync("https://key-origin-mismatch.invalid/v1", savedAi.Model, string.Empty);
                    return 23;
                }
                catch (ArgumentException) { }
            }

            _ = await ScannerService.ScanAsync();
            _ = await DefenderService.GetStatusAsync();
            _ = await InstalledAppDiscoveryService.DiscoverAsync();
            return 0;
        }
        catch { return 99; }
    }
}
