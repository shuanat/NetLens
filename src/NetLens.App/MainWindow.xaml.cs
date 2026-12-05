using System.Windows;
using Microsoft.Win32;
using NetLens.App.ViewModels;
using NetLens.Core.Analysis;
using NetLens.Core.Reading;

namespace NetLens.App;

public partial class MainWindow : Window, IChangeDialogs
{
    public MainWindow()
    {
        InitializeComponent();

        var vm = new MainViewModel(new IpHelperAdapterReader(), new PersistentAwareRouteReader(new IpHelperRouteReader(), new CimPersistentRouteSource()), new IpHelperOsRouteLookup())
        {
            PickSavePath = PickSavePath,
        };
        vm.Change.Dialogs = this;
        DataContext = vm;
        Loaded += (_, _) =>
        {
            vm.RefreshCommand.Execute(null);
            vm.Journal.ReloadCommand.Execute(null);
        };
    }

    public IReadOnlyList<string>? Prompt(string titleKey, IReadOnlyList<PromptField> fields)
    {
        var window = new PromptWindow(this, titleKey, fields);
        return window.ShowDialog() == true ? window.Values : null;
    }

    public PreviewDecision? ShowPreview(ChangePreview preview)
    {
        var window = new PreviewWindow(this, preview);
        return window.ShowDialog() == true ? window.Decision : null;
    }

    private string? PickSavePath(string fileName, string filter)
    {
        var dialog = new SaveFileDialog { FileName = fileName, Filter = filter };
        return dialog.ShowDialog(this) == true ? dialog.FileName : null;
    }
}
