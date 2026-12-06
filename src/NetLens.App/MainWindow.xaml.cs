using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using NetLens.App.Localization;
using NetLens.App.Navigation;
using NetLens.App.ViewModels;
using NetLens.Core.Monitoring;
using NetLens.Core.Analysis;
using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Service;
using NetLens.Core.Models;
using NetLens.Core.Reading;

namespace NetLens.App;

public partial class MainWindow : Window, IChangeDialogs, IWfpDialogs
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
        vm.PacketPath.ProgramFieldRequested += (_, _) =>
        {
            PacketProgram.Focus();
            PacketProgram.SelectAll();
        };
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
        vm.Firewall.Wfp!.Dialogs = this;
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

    public WfpRuleInput? AskNewRule(IReadOnlyList<AdapterInfo> adapters)
    {
        var window = new WfpRuleWindow(this, adapters);
        return window.ShowDialog() == true ? window.Input : null;
    }

    public PreviewDecision? ShowWfpPreview(WfpPreview preview)
    {
        var window = new PreviewWindow(this, new PreviewContent(preview.Lines, preview.Issues, [], preview.HasErrors, preview.Notes, TimerRequired: preview.ShowTimer, ShowTimer: preview.ShowTimer));
        return window.ShowDialog() == true ? window.Decision ?? new PreviewDecision(null) : null;
    }

    private MainViewModel ViewModel => (MainViewModel)DataContext;

    // The global keys. The window handles them first, so they work in every region.
    private void OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        var modifiers = Keyboard.Modifiers;
        var ctrl = modifiers == ModifierKeys.Control;
        var ctrlShift = modifiers == (ModifierKeys.Control | ModifierKeys.Shift);
        var nav = ViewModel.Navigation;
        var key = e.Key == Key.System ? e.SystemKey : e.Key;
        switch (key)
        {
            case Key.F5 when modifiers == ModifierKeys.None:
                if (ViewModel.RefreshCommand.CanExecute(null))
                {
                    ViewModel.RefreshCommand.Execute(null);
                }

                break;
            case Key.K or Key.L when ctrl:
                FocusOmnibox();
                break;
            case >= Key.D1 and <= Key.D4 when ctrl:
                nav.Open(Pages.FirstOf((PageGroup)(key - Key.D1)));
                break;
            case Key.Tab when ctrl || ctrlShift:
                nav.Open(Pages.Step(nav.SelectedPage.Id, ctrlShift ? -1 : 1));
                break;
            case Key.F6 when modifiers is ModifierKeys.None or ModifierKeys.Shift:
                MoveToRegion(modifiers == ModifierKeys.Shift ? -1 : 1);
                break;
            case Key.F when ctrl && FilterOf(nav.SelectedPage.Id) is { } filter:
                filter.Focus();
                filter.SelectAll();
                break;
            case Key.Escape when ViewModel.Health.IsFindingsOpen:
                ViewModel.Health.IsFindingsOpen = false;
                break;
            case Key.Escape when Omnibox.IsKeyboardFocusWithin && !Omnibox.IsDropDownOpen:
                ViewModel.Omnibox.ClearCommand.Execute(null);
                break;
            case Key.I when ctrl && HasInspector(nav.SelectedPage.Id):
                if (ViewModel.IsInspectorOpen)
                {
                    CloseInspector();
                }
                else
                {
                    ViewModel.IsInspectorOpen = true;
                }

                break;
            case Key.Enter when modifiers == ModifierKeys.None && (AdapterCards.IsKeyboardFocusWithin || AdaptersGrid.IsKeyboardFocusWithin || RoutesGrid.IsKeyboardFocusWithin):
                // Enter in a table opens the inspector for the row. It does not move to the next row.
                ViewModel.IsInspectorOpen = true;
                break;
            default:
                return;
        }

        e.Handled = true;
    }

    private static bool HasInspector(PageId page) => page is PageId.Adapters or PageId.Routes;

    // Esc closes the inspector. This handler runs after the controls, so Esc first closes an open drop-down list.
    private void OnKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Escape || Keyboard.Modifiers != ModifierKeys.None || !ViewModel.IsInspectorOpen || !HasInspector(ViewModel.Navigation.SelectedPage.Id))
        {
            return;
        }

        CloseInspector();
        e.Handled = true;
    }

    private void OnCloseInspector(object sender, RoutedEventArgs e) => CloseInspector();

    // A button with a menu: the click opens the menu under the button.
    private void OnOpenMoreMenu(object sender, RoutedEventArgs e)
    {
        if (sender is Button { ContextMenu: { } menu } button)
        {
            menu.PlacementTarget = button;
            menu.Placement = PlacementMode.Bottom;
            menu.IsOpen = true;
        }
    }

    // Esc, Ctrl+I, and the close button close the inspector in the same way.
    private void CloseInspector()
    {
        var hadFocus = InspectorOf(ViewModel.Navigation.SelectedPage.Id)?.IsKeyboardFocusWithin == true;
        ViewModel.IsInspectorOpen = false;
        if (hadFocus)
        {
            // The focus was in the inspector, which is now hidden. Give it back to the list of the page.
            Control list = ViewModel.Navigation.SelectedPage.Id == PageId.Routes ? RoutesGrid : ViewModel.ShowCards ? AdapterCards : AdaptersGrid;
            list.Focus();
        }
    }

    private Controls.Region? InspectorOf(PageId page) => page switch
    {
        PageId.Adapters => AdapterInspector,
        PageId.Routes => RouteInspector,
        _ => null,
    };

    private TextBox? FilterOf(PageId page) => page switch
    {
        PageId.Adapters => AdapterFilter,
        PageId.Routes => RoutesFilter,
        PageId.WindowsFirewall => FirewallFilter,
        PageId.Connections => ConnectionsFilter,
        _ => null,
    };

    // F6 and Shift+F6: the sidebar, the page, the inspector (if it is open), and the banner zone (if it shows a banner).
    private void MoveToRegion(int step)
    {
        var regions = new List<FrameworkElement> { Sidebar, PageHost };
        if (InspectorOf(ViewModel.Navigation.SelectedPage.Id) is { IsVisible: true } inspector)
        {
            regions.Add(inspector);
        }

        if (ViewModel.Banners.Visible.Count > 0)
        {
            regions.Add(BannerZone);
        }

        // The inspector is inside the page, so the last region that holds the focus is the most exact one.
        var focused = Keyboard.FocusedElement as DependencyObject;
        var current = regions.FindLastIndex(r => focused is not null && (r == focused || r.IsAncestorOf(focused)));
        var next = regions[current < 0 ? 0 : (((current + step) % regions.Count) + regions.Count) % regions.Count];
        if (next == Sidebar)
        {
            var item = FindDescendant<ListBoxItem>(Sidebar, i => i.IsSelected);
            if (item is not null)
            {
                item.Focus();
                return;
            }
        }

        FindDescendant<Control>(next, c => c.Focusable && c.IsTabStop && c.IsEnabled && c.IsVisible)?.Focus();
    }

    // The editable ComboBox does not take the focus itself. Its text box does.
    private void FocusOmnibox()
    {
        if (Omnibox.Template.FindName("PART_EditableTextBox", Omnibox) is TextBox box)
        {
            box.Focus();
            box.SelectAll();
        }
    }

    private static T? FindDescendant<T>(DependencyObject root, Func<T, bool> match)
        where T : DependencyObject
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T t && match(t))
            {
                return t;
            }

            if (FindDescendant(child, match) is { } found)
            {
                return found;
            }
        }

        return null;
    }

    private void OnSizeChanged(object sender, SizeChangedEventArgs e)
    {
        ViewModel.Navigation.OnWidthChanged(e.NewSize.Width);
        ViewModel.PacketPath.IsVertical = e.NewSize.Width < 1100;
    }

    private void OnDeactivated(object? sender, EventArgs e) => ViewModel.Health.IsFindingsOpen = false;

    // A selection from the health strip or a finding can be out of view. Show it.
    private void ScrollSelectionIntoView(object sender, SelectionChangedEventArgs e)
    {
        if (sender is DataGrid grid && grid.SelectedItem is { } item)
        {
            grid.Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () => grid.ScrollIntoView(item));
        }
        else if (sender is ListBox { SelectedItem: { } card } list)
        {
            list.Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () => list.ScrollIntoView(card));
        }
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
