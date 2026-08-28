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
            if (SmartRuleDiscoveryService.NormalizeIdentity("7-Zip 26.00 (x64)") != "7zip2600x64") return 37;
            var versionedAliases = SmartRuleDiscoveryService.GetIdentityAliases("7-Zip 26.00 (x64)");
            if (!versionedAliases.Contains("7zip", StringComparer.OrdinalIgnoreCase)) return 44;
            var chineseVersionAliases = SmartRuleDiscoveryService.GetIdentityAliases("抖音安全组件 版本 5.3.3.41");
            if (!chineseVersionAliases.Contains("抖音安全组件", StringComparer.OrdinalIgnoreCase)) return 45;
            var rejectedEvidence = new GuardianCleaner.Windows.Models.SmartRuleEvidence
            {
                Kind = GuardianCleaner.Windows.Models.SmartEvidenceKind.Directory,
                Confidence = GuardianCleaner.Windows.Models.SmartConfidence.Reference,
                SafetyState = GuardianCleaner.Windows.Models.SmartSafetyState.Rejected,
                Value = Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                DisplayValue = "系统目录",
                Reason = "测试安全拦截",
                CanSelect = false,
                IsSelected = true
            };
            if (rejectedEvidence.IsSelected) return 38;
            var smartProbeDirectory = Path.Combine(Path.GetTempPath(), "CleanPilotSmartProbe", "DemoApp");
            var smartSource = new GuardianCleaner.Windows.Models.SmartSoftwareSource
            {
                Kind = GuardianCleaner.Windows.Models.SmartSoftwareSourceKind.Directory,
                Name = "Demo App",
                Publisher = "Demo Publisher",
                InstallDirectory = smartProbeDirectory
            };
            if (!SmartRuleDraftBuilder.Is360Source(new GuardianCleaner.Windows.Models.SmartSoftwareSource
                {
                    Name = "360安全卫士",
                    Publisher = "Beijing Qihoo Technology Co. Ltd."
                })) return 46;
            var smartAnalysis = new GuardianCleaner.Windows.Models.SmartRuleAnalysisResult
            {
                Source = smartSource,
                SuggestedName = smartSource.Name,
                Evidence =
                [
                    new GuardianCleaner.Windows.Models.SmartRuleEvidence
                    {
                        Kind = GuardianCleaner.Windows.Models.SmartEvidenceKind.Directory,
                        Confidence = GuardianCleaner.Windows.Models.SmartConfidence.Confirmed,
                        SafetyState = GuardianCleaner.Windows.Models.SmartSafetyState.Allowed,
                        Value = smartProbeDirectory,
                        DisplayValue = smartProbeDirectory,
                        Reason = "用户明确选择",
                        CanSelect = true,
                        IsSelected = true
                    },
                    new GuardianCleaner.Windows.Models.SmartRuleEvidence
                    {
                        Kind = GuardianCleaner.Windows.Models.SmartEvidenceKind.Keyword,
                        Confidence = GuardianCleaner.Windows.Models.SmartConfidence.Confirmed,
                        SafetyState = GuardianCleaner.Windows.Models.SmartSafetyState.Allowed,
                        Value = "demo-app-probe",
                        DisplayValue = "demo-app-probe",
                        Reason = "程序身份",
                        CanSelect = true,
                        IsSelected = true
                    },
                    new GuardianCleaner.Windows.Models.SmartRuleEvidence
                    {
                        Kind = GuardianCleaner.Windows.Models.SmartEvidenceKind.Directory,
                        Confidence = GuardianCleaner.Windows.Models.SmartConfidence.Reference,
                        SafetyState = GuardianCleaner.Windows.Models.SmartSafetyState.Review,
                        Value = Path.Combine(Path.GetTempPath(), "CleanPilotSmartProbe", "MaybeApp"),
                        DisplayValue = "可能残留",
                        Reason = "仅名称匹配",
                        CanSelect = true,
                        IsSelected = false
                    }
                ]
            };
            var smartDraft = SmartRuleDraftBuilder.Build(smartAnalysis, []);
            if (smartDraft.Rule.Enabled || smartDraft.Rule.Directories.Count != 1 || smartDraft.Rule.MatchTerms.Single() != "demo-app-probe") return 39;
            var existingSmartRule = smartDraft.Rule.Clone();
            existingSmartRule.Id = "selftest.smart.existing";
            var duplicateDraft = SmartRuleDraftBuilder.Build(smartAnalysis, [existingSmartRule]);
            if (duplicateDraft.ExistingRule?.Id != existingSmartRule.Id) return 40;
            var mergeProbe = SmartRuleDraftBuilder.Merge(existingSmartRule, smartDraft.Rule);
            if (mergeProbe.Directories.Count != 1 || mergeProbe.MatchTerms.Count != 1) return 41;
            try
            {
                _ = await SoftwareSourceResolver.ResolveExecutableAsync(Path.Combine(Path.GetTempPath(), "not-an-executable.txt"));
                return 42;
            }
            catch (ArgumentException) { }
            try
            {
                _ = await SoftwareSourceResolver.ResolveShortcutAsync(Path.Combine(Path.GetTempPath(), "missing-shortcut.lnk"));
                return 47;
            }
            catch (ArgumentException) { }
            using (var canceled = new CancellationTokenSource())
            {
                canceled.Cancel();
                try
                {
                    _ = await SmartRuleDiscoveryService.AnalyzeAsync(smartSource, cancellationToken: canceled.Token);
                    return 43;
                }
                catch (OperationCanceledException) { }
            }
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
