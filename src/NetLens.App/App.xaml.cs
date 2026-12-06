using System.Windows;
using NetLens.App.Themes;

namespace NetLens.App;

public partial class App : Application
{
    // The main window opens after OnStartup, so it gets the saved theme at once.
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        ThemeManager.Start();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        ThemeManager.Stop();
        base.OnExit(e);
    }
}
