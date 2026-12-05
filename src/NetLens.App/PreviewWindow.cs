using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using NetLens.App.Localization;
using NetLens.App.ViewModels;
using NetLens.Core.Changes;
using NetLens.Core.Changes.Ipc;
using NetLens.Core.Models;

namespace NetLens.App;

/// <summary>The preview and confirmation window (F-12, N-02). Apply is off if the plan has errors.</summary>
internal sealed class PreviewWindow : Window
{
    private readonly CheckBox autoRollback = new() { IsChecked = true, Content = Loc.Instance["AutoRollback"], Margin = new Thickness(0, 12, 0, 4) };
    private readonly TextBox seconds = new() { Text = ((int)ChangeViewModel.DefaultAutoRollback.TotalSeconds).ToString(CultureInfo.InvariantCulture), Width = 60, Padding = new Thickness(3) };
    private readonly Button apply;

    public PreviewWindow(Window owner, ChangePreview preview)
    {
        Owner = owner;
        Title = Loc.Instance["PreviewTitle"];
        Width = 760;
        Height = 620;
        MinWidth = 520;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;

        var root = new DockPanel { Margin = new Thickness(14) };

        apply = new Button { Content = Loc.Instance["Apply"], IsDefault = true, MinWidth = 90, Margin = new Thickness(0, 0, 8, 0), Padding = new Thickness(8, 3, 8, 3), IsEnabled = !preview.Plan.HasErrors };
        apply.Click += (_, _) => Accept();
        var cancel = new Button { Content = Loc.Instance["Cancel"], IsCancel = true, MinWidth = 90, Padding = new Thickness(8, 3, 8, 3) };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0), Children = { apply, cancel } };
        DockPanel.SetDock(buttons, Dock.Bottom);
        root.Children.Add(buttons);

        var timer = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(18, 0, 0, 0) };
        timer.Children.Add(new TextBlock { Text = Loc.Instance["AutoRollbackSeconds"], VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 6, 0) });
        timer.Children.Add(seconds);
        timer.SetBinding(IsEnabledProperty, new System.Windows.Data.Binding(nameof(CheckBox.IsChecked)) { Source = autoRollback });
        var options = new StackPanel { Margin = new Thickness(0, 0, 0, 0), Children = { autoRollback, timer } };
        DockPanel.SetDock(options, Dock.Bottom);
        root.Children.Add(options);

        var content = new StackPanel();
        content.Children.Add(Header(Loc.Instance["PreviewExpected"]));
        if (preview.DiffLines.Count == 0)
        {
            content.Children.Add(new TextBlock { Text = Loc.Instance["NoDiff"], Foreground = Brushes.Gray });
        }

        foreach (var line in preview.DiffLines)
        {
            content.Children.Add(new TextBlock { Text = line, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 1, 0, 1) });
        }

        if (preview.Plan.Issues.Count > 0)
        {
            content.Children.Add(Header(Loc.Instance["PreviewIssues"]));
            foreach (var issue in preview.Plan.Issues)
            {
                var (key, brush) = issue.Severity switch
                {
                    Severity.Error => ("SeverityError", Brushes.Firebrick),
                    Severity.Warning => ("SeverityWarning", Brushes.DarkGoldenrod),
                    _ => ("SeverityInfo", Brushes.Gray),
                };
                content.Children.Add(new TextBlock { Text = $"{Loc.Instance[key]}: {Loc.Instance.Translate(issue.Message)}", Foreground = brush, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 1, 0, 1) });
            }
        }

        if (preview.Plan.PreviewCommands.Count > 0)
        {
            content.Children.Add(Header(Loc.Instance["PreviewCommands"]));
            content.Children.Add(new TextBox
            {
                Text = string.Join(Environment.NewLine, preview.Plan.PreviewCommands),
                IsReadOnly = true,
                TextWrapping = TextWrapping.Wrap,
                FontFamily = new FontFamily("Consolas"),
                Padding = new Thickness(4),
                Background = new SolidColorBrush(Color.FromRgb(0xF4, 0xF4, 0xF4)),
            });
        }

        content.Children.Add(new TextBlock { Text = Loc.Instance["PreviewAdminNote"], Foreground = Brushes.Gray, Margin = new Thickness(0, 12, 0, 0), TextWrapping = TextWrapping.Wrap });
        root.Children.Add(new ScrollViewer { Content = content, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        Content = root;
    }

    public PreviewDecision? Decision { get; private set; }

    private static TextBlock Header(string text) =>
        new() { Text = text, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 12, 0, 4) };

    private void Accept()
    {
        TimeSpan? after = null;
        if (autoRollback.IsChecked == true)
        {
            if (!int.TryParse(seconds.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var s)
                || s < HelperProtocol.MinAutoRollbackSeconds || s > HelperProtocol.MaxAutoRollbackSeconds)
            {
                seconds.Focus();
                seconds.SelectAll();
                return;
            }

            after = TimeSpan.FromSeconds(s);
        }

        Decision = new PreviewDecision(after);
        DialogResult = true;
    }
}
