using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using NetLens.App.Localization;
using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Service;
using NetLens.Core.Models;

namespace NetLens.App;

/// <summary>The dialog of a new firewall rule of NetLens (F-31). It only collects text. The planner checks the meaning.</summary>
internal sealed class WfpRuleWindow : Window
{
    private readonly TextBox name = new() { Padding = new Thickness(3) };
    private readonly ComboBox direction = new() { SelectedIndex = 0 };
    private readonly ComboBox action = new() { SelectedIndex = 0 };
    private readonly ComboBox protocol = new() { SelectedIndex = 0 };
    private readonly TextBox localAddress = new() { Padding = new Thickness(3) };
    private readonly TextBox remoteAddress = new() { Padding = new Thickness(3) };
    private readonly TextBox localPort = new() { Padding = new Thickness(3) };
    private readonly TextBox remotePort = new() { Padding = new Thickness(3) };
    private readonly TextBox program = new() { Padding = new Thickness(3) };
    private readonly ComboBox adapter = new() { DisplayMemberPath = nameof(AdapterChoiceItem.Text), SelectedIndex = 0 };

    private static readonly FontFamily DataFont = new("Cascadia Mono, Consolas");

    private sealed record AdapterChoiceItem(ulong? Luid, string Text);

    public WfpRuleWindow(Window owner, IReadOnlyList<AdapterInfo> adapters)
    {
        Owner = owner;
        Title = Loc.Instance["WfpRuleTitle"];
        SizeToContent = SizeToContent.WidthAndHeight;
        MinWidth = 480;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ResizeMode = ResizeMode.NoResize;
        this.SetResourceReference(ForegroundProperty, "Text.Primary");

        direction.Items.Add(Loc.Instance["FwOut"]);
        direction.Items.Add(Loc.Instance["FwIn"]);
        action.Items.Add(Loc.Instance["FwBlock"]);
        action.Items.Add(Loc.Instance["FwAllow"]);
        foreach (var text in new[] { Loc.Instance["FwAny"], "TCP", "UDP", "ICMPv4", "ICMPv6" })
        {
            protocol.Items.Add(text);
        }

        adapter.Items.Add(new AdapterChoiceItem(null, Loc.Instance["AnyAdapter"]));
        foreach (var a in adapters.OrderBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase))
        {
            adapter.Items.Add(new AdapterChoiceItem(a.InterfaceLuid, a.Name));
        }

        adapter.SelectedIndex = 0;

        // Addresses, ports, and paths use the data font. Each field gets its label as the automation name.
        foreach (var box in new[] { localAddress, remoteAddress, localPort, remotePort, program })
        {
            box.FontFamily = DataFont;
        }

        var panel = new StackPanel { Margin = new Thickness(14) };
        Add(panel, "FieldRuleName", name);
        var row = new StackPanel { Orientation = Orientation.Horizontal };
        row.Children.Add(Labeled("ColDirection", direction, 130));
        row.Children.Add(Labeled("ColAction", action, 130));
        row.Children.Add(Labeled("ColProto", protocol, 130));
        panel.Children.Add(row);
        Add(panel, "FieldLocalAddress", localAddress);
        Add(panel, "FieldRemoteAddress", remoteAddress);
        Add(panel, "FieldLocalPort", localPort);
        Add(panel, "FieldRemotePort", remotePort);

        panel.Children.Add(new TextBlock { Text = Loc.Instance["FieldProgramExe"], Margin = new Thickness(0, 6, 0, 2), TextWrapping = TextWrapping.Wrap, MaxWidth = 520 });
        var browse = new Button { Content = Loc.Instance["Browse"], Margin = new Thickness(6, 0, 0, 0), Padding = new Thickness(8, 2, 8, 2) };
        browse.Click += (_, _) =>
        {
            var dialog = new OpenFileDialog { Filter = Loc.Instance["FilterPrograms"], CheckFileExists = true };
            if (dialog.ShowDialog(this) == true)
            {
                program.Text = dialog.FileName;
            }
        };
        DockPanel.SetDock(browse, Dock.Right);
        AutomationProperties.SetName(program, Loc.Instance["FieldProgramExe"]);
        AutomationProperties.SetName(browse, Loc.Instance["Browse"]);
        panel.Children.Add(new DockPanel { Children = { browse, program } });

        panel.Children.Add(new TextBlock { Text = Loc.Instance["ColAdapter"], Margin = new Thickness(0, 6, 0, 2) });
        AutomationProperties.SetName(adapter, Loc.Instance["ColAdapter"]);
        panel.Children.Add(adapter);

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
        Loaded += (_, _) => name.Focus();
    }

    /// <summary>The text of the dialog. Call it after the dialog returned true.</summary>
    public WfpRuleInput Input => new(
        name.Text,
        direction.SelectedIndex == 1 ? FirewallDirection.Inbound : FirewallDirection.Outbound,
        action.SelectedIndex == 1 ? FirewallAction.Allow : FirewallAction.Block,
        protocol.SelectedIndex switch { 1 => WfpProtocol.Tcp, 2 => WfpProtocol.Udp, 3 => WfpProtocol.IcmpV4, 4 => WfpProtocol.IcmpV6, _ => WfpProtocol.Any },
        localAddress.Text,
        remoteAddress.Text,
        localPort.Text,
        remotePort.Text,
        program.Text,
        (adapter.SelectedItem as AdapterChoiceItem)?.Luid);

    private static void Add(StackPanel panel, string labelKey, Control box)
    {
        var label = Loc.Instance[labelKey];
        AutomationProperties.SetName(box, label);
        panel.Children.Add(new TextBlock { Text = label, Margin = new Thickness(0, 6, 0, 2), TextWrapping = TextWrapping.Wrap, MaxWidth = 520 });
        panel.Children.Add(box);
    }

    private static StackPanel Labeled(string labelKey, Control box, double width)
    {
        box.Width = width;
        AutomationProperties.SetName(box, Loc.Instance[labelKey]);
        return new StackPanel
        {
            Margin = new Thickness(0, 6, 12, 0),
            Children = { new TextBlock { Text = Loc.Instance[labelKey], Margin = new Thickness(0, 0, 0, 2) }, box },
        };
    }
}
