using System.Globalization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using NetLens.App.Localization;
using NetLens.App.ViewModels;
using NetLens.Core.Changes;
using NetLens.Core.Changes.Ipc;
using NetLens.Core.Models;

namespace NetLens.App;

/// <summary>What the preview window shows. A trial of firewall rules uses <see cref="TimerRequired"/>.</summary>
internal sealed record PreviewContent(
    IReadOnlyList<string> DiffLines,
    IReadOnlyList<ValidationIssue> Issues,
    IReadOnlyList<string> Commands,
    bool HasErrors,
    IReadOnlyList<string> Notes,
    bool TimerRequired,
    bool ShowTimer);

/// <summary>The preview and confirmation window (F-12, N-02). Apply is off if the plan has errors.</summary>
internal sealed class PreviewWindow : Window
{
    private readonly CheckBox autoRollback = new() { IsChecked = true, Content = Loc.Instance["AutoRollback"], Margin = new Thickness(0, 12, 0, 4) };
    private readonly TextBox seconds = new() { Text = ((int)ChangeViewModel.DefaultAutoRollback.TotalSeconds).ToString(CultureInfo.InvariantCulture), Width = 60, Padding = new Thickness(3) };
    private static readonly FontFamily DataFont = new("Cascadia Mono, Consolas");
    private static readonly FontFamily IconFont = new("Segoe Fluent Icons, Segoe MDL2 Assets");
    private readonly Button apply;

    public PreviewWindow(Window owner, ChangePreview preview)
        : this(owner, new PreviewContent(preview.DiffLines, preview.Plan.Issues, preview.Plan.PreviewCommands, preview.Plan.HasErrors, [], TimerRequired: false, ShowTimer: true))
    {
    }

    public PreviewWindow(Window owner, PreviewContent preview)
    {
        Owner = owner;
        Title = Loc.Instance["PreviewTitle"];
        Width = 760;
        Height = 620;
        MinWidth = 520;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        this.SetResourceReference(ForegroundProperty, "Text.Primary");
        AutomationProperties.SetName(seconds, Loc.Instance["AutoRollbackSeconds"]);

        var root = new DockPanel { Margin = new Thickness(14) };

        // No button is the default button, so Enter does not apply a change (N-02).
        apply = new Button { Content = Loc.Instance["Apply"], MinWidth = 90, Margin = new Thickness(0, 0, 8, 0), Padding = new Thickness(8, 3, 8, 3), IsEnabled = !preview.HasErrors };
        apply.Click += (_, _) => Accept();
        var cancel = new Button { Content = Loc.Instance["Cancel"], IsCancel = true, MinWidth = 90, Padding = new Thickness(8, 3, 8, 3) };
        apply.SetResourceReference(StyleProperty, "AccentButtonStyle");
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        if (preview.HasErrors)
        {
            // Apply is off. The reason stands next to the button, and the tooltip of the button says the same.
            var reason = Loc.Instance["PreviewApplyBlocked"];
            buttons.Children.Add(Themed(new TextBlock { Text = reason, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0), TextWrapping = TextWrapping.Wrap, MaxWidth = 420 },
                TextBlock.ForegroundProperty, "State.Critical.Foreground"));
            apply.ToolTip = reason;
            ToolTipService.SetShowOnDisabled(apply, true);
        }

        buttons.Children.Add(apply);
        buttons.Children.Add(cancel);
        DockPanel.SetDock(buttons, Dock.Bottom);
        root.Children.Add(buttons);

        var timer = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(18, 0, 0, 0) };
        timer.Children.Add(new TextBlock { Text = Loc.Instance["AutoRollbackSeconds"], VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 6, 0) });
        timer.Children.Add(seconds);
        timer.SetBinding(IsEnabledProperty, new System.Windows.Data.Binding(nameof(CheckBox.IsChecked)) { Source = autoRollback });
        var options = new StackPanel { Margin = new Thickness(0, 0, 0, 0), Children = { autoRollback, timer } };
        if (preview.TimerRequired)
        {
            // A trial of firewall rules always needs the timer. Without it a wrong rule could cut the connection for good.
            autoRollback.IsEnabled = false;
            timer.SetBinding(IsEnabledProperty, new System.Windows.Data.Binding { Source = true });
        }

        options.Visibility = preview.ShowTimer ? Visibility.Visible : Visibility.Collapsed;
        DockPanel.SetDock(options, Dock.Bottom);
        root.Children.Add(options);

        var content = new StackPanel();
        if (preview.Commands.Count > 0)
        {
            content.Children.Add(Header(Loc.Instance["PreviewCommands"]));
            var commands = Themed(
                new TextBox
                {
                    Text = string.Join(Environment.NewLine, preview.Commands),
                    IsReadOnly = true,
                    TextWrapping = TextWrapping.Wrap,
                    FontFamily = DataFont,
                    Padding = new Thickness(4),
                },
                BackgroundProperty, "Surface.Card");
            AutomationProperties.SetName(commands, Loc.Instance["PreviewCommands"]);
            content.Children.Add(commands);
        }

        content.Children.Add(Header(Loc.Instance["PreviewExpected"]));
        if (preview.DiffLines.Count == 0)
        {
            content.Children.Add(Themed(new TextBlock { Text = Loc.Instance["NoDiff"] }, TextBlock.ForegroundProperty, "Text.Secondary"));
        }

        foreach (var line in preview.DiffLines)
        {
            // + is added and - is removed. The first character is the sign, so the color is not the only sign.
            var text = new TextBlock { Text = line, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 1, 0, 1), FontFamily = DataFont };
            var brush = line.StartsWith('+') ? "State.Success.Foreground" : line.StartsWith('-') ? "State.Critical.Foreground" : null;
            content.Children.Add(brush is null ? text : Themed(text, TextBlock.ForegroundProperty, brush));
        }

        if (preview.Issues.Count > 0)
        {
            content.Children.Add(Header(Loc.Instance["PreviewIssues"]));
            foreach (var issue in preview.Issues)
            {
                var (key, brush, glyph) = issue.Severity switch
                {
                    Severity.Error => ("SeverityError", "State.Critical.Foreground", ""),
                    Severity.Warning => ("SeverityWarning", "State.Caution.Foreground", ""),
                    _ => ("SeverityInfo", "Text.Secondary", ""),
                };
                var icon = Themed(new TextBlock { Text = glyph, FontFamily = IconFont, FontSize = 14, Margin = new Thickness(0, 1, 8, 0), VerticalAlignment = VerticalAlignment.Top }, TextBlock.ForegroundProperty, brush);
                // A screen reader would read the glyph as "?". WPF cannot hide it, so it gets the severity word as its name.
                AutomationProperties.SetName(icon, Loc.Instance[key]);
                DockPanel.SetDock(icon, Dock.Left);
                var message = Themed(
                    new TextBlock { Text = $"{Loc.Instance[key]}: {Loc.Instance.Translate(issue.Message)}", TextWrapping = TextWrapping.Wrap },
                    TextBlock.ForegroundProperty, brush);
                content.Children.Add(new DockPanel { Margin = new Thickness(0, 2, 0, 2), Children = { icon, message } });
            }
        }

        foreach (var note in preview.Notes)
        {
            content.Children.Add(new TextBlock { Text = note, TextWrapping = TextWrapping.Wrap, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 10, 0, 0) });
        }

        content.Children.Add(Themed(new TextBlock { Text = Loc.Instance["PreviewAdminNote"], Margin = new Thickness(0, 12, 0, 0), TextWrapping = TextWrapping.Wrap }, TextBlock.ForegroundProperty, "Text.Secondary"));
        root.Children.Add(new ScrollViewer { Content = content, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        Content = root;
    }

    public PreviewDecision? Decision { get; private set; }

    // The brush follows the theme tokens, also when the theme changes while the window is open.
    private static T Themed<T>(T element, DependencyProperty property, string key)
        where T : FrameworkElement
    {
        element.SetResourceReference(property, key);
        return element;
    }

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
