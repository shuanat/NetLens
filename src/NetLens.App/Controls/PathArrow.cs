using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace NetLens.App.Controls;

/// <summary>
/// The arrow between two nodes of the packet path. The color is always the same. A dashed arrow goes to a node after a
/// node without data, or to the route that the program estimates. A screen reader does not need the arrow:
/// the text of the path says the same.
/// </summary>
public sealed class PathArrow : FrameworkElement
{
    private const double Thickness = 1.5;
    private const double Head = 5;

    public static readonly DependencyProperty OrientationProperty = DependencyProperty.Register(
        nameof(Orientation), typeof(Orientation), typeof(PathArrow),
        new FrameworkPropertyMetadata(Orientation.Horizontal, FrameworkPropertyMetadataOptions.AffectsMeasure | FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty IsDashedProperty = DependencyProperty.Register(
        nameof(IsDashed), typeof(bool), typeof(PathArrow), new FrameworkPropertyMetadata(false, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty StrokeProperty = DependencyProperty.Register(
        nameof(Stroke), typeof(Brush), typeof(PathArrow), new FrameworkPropertyMetadata(Brushes.Gray, FrameworkPropertyMetadataOptions.AffectsRender));

    public PathArrow()
    {
        // The brush follows the theme. A change of the theme draws the arrow again.
        SetResourceReference(StrokeProperty, "Text.Secondary");
        SnapsToDevicePixels = true;
    }

    /// <summary>Horizontal points to the right. Vertical points down.</summary>
    public Orientation Orientation { get => (Orientation)GetValue(OrientationProperty); set => SetValue(OrientationProperty, value); }

    public bool IsDashed { get => (bool)GetValue(IsDashedProperty); set => SetValue(IsDashedProperty, value); }

    public Brush Stroke { get => (Brush)GetValue(StrokeProperty); set => SetValue(StrokeProperty, value); }

    protected override Size MeasureOverride(Size availableSize) =>
        Orientation == Orientation.Horizontal ? new Size(32, 12) : new Size(12, 24);

    protected override void OnRender(DrawingContext drawingContext)
    {
        var pen = new Pen(Stroke, Thickness) { DashStyle = IsDashed ? new DashStyle([3, 2], 0) : DashStyles.Solid };
        var horizontal = Orientation == Orientation.Horizontal;
        var w = ActualWidth;
        var h = ActualHeight;
        var start = horizontal ? new Point(2, h / 2) : new Point(w / 2, 2);
        var end = horizontal ? new Point(w - 2, h / 2) : new Point(w / 2, h - 2);
        drawingContext.DrawLine(pen, start, horizontal ? new Point(end.X - 1, end.Y) : new Point(end.X, end.Y - 1));

        // The head is always solid, so a dashed arrow still shows its direction.
        var head = new StreamGeometry();
        using (var g = head.Open())
        {
            g.BeginFigure(end, isFilled: true, isClosed: true);
            g.LineTo(horizontal ? new Point(end.X - Head, end.Y - (Head * 0.7)) : new Point(end.X - (Head * 0.7), end.Y - Head), true, false);
            g.LineTo(horizontal ? new Point(end.X - Head, end.Y + (Head * 0.7)) : new Point(end.X + (Head * 0.7), end.Y - Head), true, false);
        }

        head.Freeze();
        drawingContext.DrawGeometry(Stroke, null, head);
    }
}
