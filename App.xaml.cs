using System.Security.Principal;
using System.Windows;
using GuardianCleaner.Windows.Services;

namespace GuardianCleaner.Windows;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        if (e.Args.Length == 1 && e.Args[0] == "--reset-admin-account")
        {
            try
            {
                await AuthService.ResetAsync();
                Shutdown(0);
            }
            catch
            {
                Shutdown(51);
            }
            return;
        }

        if (e.Args.Length == 1 && e.Args[0] == "--self-test")
        {
            var code = await SelfTestService.RunAsync();
            Shutdown(code);
            return;
        }

        if (e.Args.Length == 1 && e.Args[0] == "--ai-connection-test")
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(65));
            try
            {
                _ = await AiService.TestSavedConnectionAsync(timeout.Token);
                Shutdown(0);
            }
            catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.Unauthorized) { Shutdown(41); }
            catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.Forbidden) { Shutdown(42); }
            catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound) { Shutdown(43); }
            catch (HttpRequestException ex) when ((int?)ex.StatusCode == 429) { Shutdown(44); }
            catch (OperationCanceledException) { Shutdown(45); }
            catch (HttpRequestException) { Shutdown(46); }
            catch { Shutdown(49); }
            return;
        }

        if (e.Args.Length == 1 && e.Args[0] is "--elevated-clean" or "--elevated-protect" or "--elevated-defender-quick")
        {
            if (!IsAdministrator())
            {
                Shutdown(5);
                return;
            }

            var exitCode = e.Args[0] switch
            {
                "--elevated-clean" => await CleanupEngine.CleanAsync(),
                "--elevated-protect" => await ProtectionService.EnableAsync(),
                "--elevated-defender-quick" => await DefenderService.StartQuickScanAsync(),
                _ => 2
            };
            Shutdown(exitCode);
            return;
        }

        await RuleStore.ApplyMigrationsAsync();
        var window = new MainWindow();
        MainWindow = window;
        window.Show();
    }

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
