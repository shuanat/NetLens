using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using NetLens.App.Localization;
using NetLens.Core.Analysis;

namespace NetLens.App.Controls;

/// <summary>
/// The network map (F-08) on a plain Canvas: four columns (host, adapters, subnets, gateways) with lines between the boxes.
/// An adapter box has the color of its category. A box with a conflict warning has a thick border in the critical color.
/// The colors come from the theme tokens (Map.*), so a change of the theme changes the boxes at once.
/// The boxes exist only while the map is on the screen. A closed page keeps no boxes.
/// </summary>
public sealed class NetworkMapCanvas : Canvas
{
    public static readonly DependencyProperty MapProperty = DependencyProperty.Register(
        nameof(Map), typeof(NetworkMap), typeof(NetworkMapCanvas),
        new PropertyMetadata(null, (d, _) => ((NetworkMapCanvas)d).Rebuild()));

    private const double BoxWidth = 170;
    private const double BoxHeight = 38;

    public NetworkMapCanvas()
    {
        AutomationProperties.SetName(this, Loc.Instance["TabMap"]);
        SizeChanged += (_, _) => Rebuild();
        Loaded += (_, _) => Rebuild();
        Unloaded += (_, _) => Children.Clear();
    }

    public NetworkMap? Map
    {
        get => (NetworkMap?)GetValue(MapProperty);
        set => SetValue(MapProperty, value);
    }

    private static string FillKey(MapNode node) => node.Kind switch
    {
        MapNodeKind.Host => "Map.Host",
        MapNodeKind.Adapter => node.Category switch
        {
            AdapterCategory.Physical => "Map.Physical",
            AdapterCategory.Wsl => "Map.Wsl",
            AdapterCategory.Docker => "Map.Docker",
            AdapterCategory.HyperV => "Map.HyperV",
            AdapterCategory.Vpn => "Map.Vpn",
            _ => "Map.Other",
        },
        _ => "Map.Subnet",
    };

    // The category is also in words, because the colors of the boxes are not the only sign (and High Contrast has one color).
    private static string Describe(MapNode node)
    {
        var category = node.Kind == MapNodeKind.Adapter
            ? node.Category switch
            {
                AdapterCategory.Wsl => Loc.Instance["BadgeWsl"],
                AdapterCategory.Docker => Loc.Instance["BadgeDocker"],
                AdapterCategory.HyperV => Loc.Instance["BadgeHyperV"],
                AdapterCategory.Vpn => Loc.Instance["BadgeVpn"],
                AdapterCategory.Loopback => Loc.Instance["BadgeLoopback"],
                _ => null,
            }
            : null;
        return category is null ? node.Label : $"{node.Label} ({category})";
    }

    private void Rebuild()
    {
        Children.Clear();
        if (Map is not { } map || !IsLoaded || ActualWidth < 100 || ActualHeight < 60)
        {
            return;
        }

        var columns = new[] { MapNodeKind.Host, MapNodeKind.Adapter, MapNodeKind.Subnet, MapNodeKind.Gateway };
        var centers = new Dictionary<string, Point>();
        var step = (ActualWidth - BoxWidth) / (columns.Length - 1);
        for (var c = 0; c < columns.Length; c++)
        {
            var column = map.Nodes.Where(n => n.Kind == columns[c]).ToList();
            var slot = ActualHeight / Math.Max(1, column.Count);
            for (var i = 0; i < column.Count; i++)
            {
                centers[column[i].Id] = new Point((c * step) + (BoxWidth / 2), (slot * i) + (slot / 2));
            }
        }

        foreach (var edge in map.Edges)
        {
            if (centers.TryGetValue(edge.FromId, out var a) && centers.TryGetValue(edge.ToId, out var b))
            {
                var line = new Line { X1 = a.X + (BoxWidth / 2), Y1 = a.Y, X2 = b.X - (BoxWidth / 2), Y2 = b.Y, StrokeThickness = 1.2 };
                line.SetResourceReference(Shape.StrokeProperty, "Map.Line");
                Children.Add(line);
            }
        }

        foreach (var node in map.Nodes)
        {
            var center = centers[node.Id];
            var box = new Border
            {
                Width = BoxWidth,
                Height = BoxHeight,
                CornerRadius = new CornerRadius(4),
                BorderThickness = new Thickness(node.HasWarning ? 2 : 1),
                ToolTip = Describe(node),
            };
            AutomationProperties.SetName(box, Describe(node));
            box.SetResourceReference(Border.BackgroundProperty, FillKey(node));
            box.SetResourceReference(Border.BorderBrushProperty, node.HasWarning ? "State.Critical.Foreground" : "Map.Border");
            var text = new TextBlock
            {
                Text = node.Label,
                TextTrimming = TextTrimming.CharacterEllipsis,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(4, 0, 4, 0),
            };
            text.SetResourceReference(TextBlock.ForegroundProperty, "Map.Text");
            if (node.HasWarning)
            {
                // The border color is not the only sign of a warning. The Warning icon stands before the label.
                var icon = new TextBlock
                {
                    Text = "",
                    FontSize = 12,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(6, 0, 0, 0),
                    FontFamily = TryFindResource("IconFont") as FontFamily ?? new FontFamily("Segoe MDL2 Assets"),
                };
                icon.SetResourceReference(TextBlock.ForegroundProperty, "Map.Text");
                var row = new DockPanel();
                DockPanel.SetDock(icon, Dock.Left);
                row.Children.Add(icon);
                row.Children.Add(text);
                box.Child = row;
            }
            else
            {
                box.Child = text;
            }
            SetLeft(box, center.X - (BoxWidth / 2));
            SetTop(box, center.Y - (BoxHeight / 2));
            Children.Add(box);
        }
    }
}
