using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using NetLens.Core.Analysis;

namespace NetLens.App.Controls;

/// <summary>
/// The network map (F-08) on a plain Canvas: four columns (host, adapters, subnets, gateways) with lines between the boxes.
/// An adapter box has the color of its category. A box with a conflict warning has a thick red border.
/// </summary>
public sealed class NetworkMapCanvas : Canvas
{
    public static readonly DependencyProperty MapProperty = DependencyProperty.Register(
        nameof(Map), typeof(NetworkMap), typeof(NetworkMapCanvas),
        new PropertyMetadata(null, (d, _) => ((NetworkMapCanvas)d).Rebuild()));

    private const double BoxWidth = 170;
    private const double BoxHeight = 38;

    public NetworkMapCanvas() => SizeChanged += (_, _) => Rebuild();

    public NetworkMap? Map
    {
        get => (NetworkMap?)GetValue(MapProperty);
        set => SetValue(MapProperty, value);
    }

    private static Color CategoryColor(AdapterCategory? category) => category switch
    {
        AdapterCategory.Physical => Color.FromRgb(0xC8, 0xE6, 0xC9),
        AdapterCategory.Wsl => Color.FromRgb(0xFF, 0xE0, 0xB2),
        AdapterCategory.Docker => Color.FromRgb(0xBB, 0xDE, 0xFB),
        AdapterCategory.HyperV => Color.FromRgb(0xD1, 0xC4, 0xE9),
        AdapterCategory.Vpn => Color.FromRgb(0xF8, 0xBB, 0xD0),
        _ => Color.FromRgb(0xE0, 0xE0, 0xE0),
    };

    private void Rebuild()
    {
        Children.Clear();
        if (Map is not { } map || ActualWidth < 100 || ActualHeight < 60)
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

        var linePen = new SolidColorBrush(Color.FromRgb(0x90, 0x90, 0x90));
        foreach (var edge in map.Edges)
        {
            if (centers.TryGetValue(edge.FromId, out var a) && centers.TryGetValue(edge.ToId, out var b))
            {
                Children.Add(new Line { X1 = a.X + (BoxWidth / 2), Y1 = a.Y, X2 = b.X - (BoxWidth / 2), Y2 = b.Y, Stroke = linePen, StrokeThickness = 1.2 });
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
                Background = new SolidColorBrush(node.Kind switch
                {
                    MapNodeKind.Host => Color.FromRgb(0xFF, 0xF9, 0xC4),
                    MapNodeKind.Adapter => CategoryColor(node.Category),
                    _ => Colors.White,
                }),
                BorderBrush = node.HasWarning ? Brushes.Firebrick : Brushes.Gray,
                BorderThickness = new Thickness(node.HasWarning ? 3 : 1),
                ToolTip = node.Label,
                Child = new TextBlock
                {
                    Text = node.Label,
                    TextTrimming = TextTrimming.CharacterEllipsis,
                    VerticalAlignment = VerticalAlignment.Center,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    Margin = new Thickness(4, 0, 4, 0),
                },
            };
            SetLeft(box, center.X - (BoxWidth / 2));
            SetTop(box, center.Y - (BoxHeight / 2));
            Children.Add(box);
        }
    }
}
