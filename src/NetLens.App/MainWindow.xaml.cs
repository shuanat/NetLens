using System.Windows;
using Microsoft.Win32;
using NetLens.App.ViewModels;
using NetLens.Core.Reading;

namespace NetLens.App;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();

        var vm = new MainViewModel(new IpHelperAdapterReader(), new IpHelperRouteReader())
        {
            PickSavePath = PickSavePath,
        };
        DataContext = vm;
        Loaded += (_, _) => vm.RefreshCommand.Execute(null);
    }

    private string? PickSavePath(string fileName, string filter)
    {
        var dialog = new SaveFileDialog { FileName = fileName, Filter = filter };
        return dialog.ShowDialog(this) == true ? dialog.FileName : null;
    }
}
