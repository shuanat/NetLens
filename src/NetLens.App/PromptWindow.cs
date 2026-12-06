using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using NetLens.App.Localization;
using NetLens.App.ViewModels;

namespace NetLens.App;

/// <summary>A small dialog with one text box for each field. Built in code, because the fields change for each action.</summary>
internal sealed class PromptWindow : Window
{
    private readonly List<TextBox> boxes = [];

    public PromptWindow(Window owner, string titleKey, IReadOnlyList<PromptField> fields)
    {
        Owner = owner;
        Title = Loc.Instance[titleKey].TrimEnd('…');
        SizeToContent = SizeToContent.WidthAndHeight;
        MinWidth = 420;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ResizeMode = ResizeMode.NoResize;
        this.SetResourceReference(ForegroundProperty, "Text.Primary");

        var panel = new StackPanel { Margin = new Thickness(14) };
        foreach (var field in fields)
        {
            var label = Loc.Instance[field.LabelKey];
            panel.Children.Add(new TextBlock { Text = label, Margin = new Thickness(0, 6, 0, 2), TextWrapping = TextWrapping.Wrap, MaxWidth = 460 });
            var box = new TextBox { Text = field.DefaultValue, Padding = new Thickness(3) };
            AutomationProperties.SetName(box, label);
            boxes.Add(box);
            panel.Children.Add(box);
        }

        var ok = new Button { Content = Loc.Instance["Ok"], IsDefault = true, MinWidth = 80, Margin = new Thickness(0, 0, 8, 0), Padding = new Thickness(8, 3, 8, 3) };
        ok.SetResourceReference(StyleProperty, "AccentButtonStyle");
        ok.Click += (_, _) => DialogResult = true;
        var cancel = new Button { Content = Loc.Instance["Cancel"], IsCancel = true, MinWidth = 80, Padding = new Thickness(8, 3, 8, 3) };
        panel.Children.Add(new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 14, 0, 0),
            Children = { ok, cancel },
        });
        Content = panel;
        Loaded += (_, _) => boxes.FirstOrDefault()?.Focus();
    }

    public IReadOnlyList<string> Values => [.. boxes.Select(b => b.Text)];
}
