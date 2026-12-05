using System.Windows;
using Microsoft.Win32;
using NetLens.App.Localization;
using NetLens.App.ViewModels;
using NetLens.Core.Monitoring;
using NetLens.Core.Analysis;
using NetLens.Core.Firewall;
using NetLens.Core.Reading;

namespace NetLens.App;

public partial class MainWindow : Window, IChangeDialogs
{
    public MainWindow()
    {
        InitializeComponent();

        var events = new NetworkEventSource();
        var vm = new MainViewModel(new IpHelperAdapterReader(), new PersistentAwareRouteReader(new IpHelperRouteReader(), new CimPersistentRouteSource()), new IpHelperOsRouteLookup(),
            new FirewallReader(), new IpHelperNeighborReader(), new CimNrptReader(), events)
        {
            PickSavePath = PickSavePath,
        };
        vm.PacketPath.PickProgramPath = PickProgramPath;
        try
        {
            events.Start();
        }
        catch (InvalidOperationException ex)
        {
            vm.Monitor.EventsError = Loc.Format("EvUnavailable", ex.Message);
        }

        Closed += (_, _) =>
        {
            vm.Dispose();
            events.Dispose();
        };
        vm.Change.Dialogs = this;
        DataContext = vm;
        Loaded += (_, _) =>
        {
            vm.RefreshCommand.Execute(null);
            vm.Journal.ReloadCommand.Execute(null);
            vm.Profiles.ReloadCommand.Execute(null);
        };
    }

    public IReadOnlyList<string>? Prompt(string titleKey, IReadOnlyList<PromptField> fields)
    {
        var window = new PromptWindow(this, titleKey, fields);
        return window.ShowDialog() == true ? window.Values : null;
    }

    public bool Confirm(string titleKey, string text) =>
        MessageBox.Show(this, text, Loc.Instance[titleKey], MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes;

    public PreviewDecision? ShowPreview(ChangePreview preview)
    {
        var window = new PreviewWindow(this, preview);
        return window.ShowDialog() == true ? window.Decision : null;
    }

    private string? PickProgramPath()
    {
        var dialog = new OpenFileDialog { Filter = Loc.Instance["FilterPrograms"], CheckFileExists = true };
        return dialog.ShowDialog(this) == true ? dialog.FileName : null;
    }

    private string? PickSavePath(string fileName, string filter)
    {
        var dialog = new SaveFileDialog { FileName = fileName, Filter = filter };
        return dialog.ShowDialog(this) == true ? dialog.FileName : null;
    }
}
