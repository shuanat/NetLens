using System.Globalization;
using System.Windows;
using System.Windows.Media;
using NetLens.Core.Monitoring;

namespace NetLens.App.Controls;

/// <summary>Light chart of two lines: receive and send speed. It draws with two StreamGeometry objects and uses no package.</summary>
public sealed class TrafficChart : FrameworkElement
{
    public static readonly DependencyProperty SamplesProperty = DependencyProperty.Register(
        nameof(Samples), typeof(IReadOnlyList<TrafficSample>), typeof(TrafficChart),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    // The brushes come from the theme tokens. A change of the theme sets them again, and the chart draws again.
    private static readonly DependencyProperty RxBrushProperty = BrushProperty("RxBrush");
    private static readonly DependencyProperty TxBrushProperty = BrushProperty("TxBrush");
    private static readonly DependencyProperty GridBrushProperty = BrushProperty("GridBrush");
    private static readonly DependencyProperty GroundBrushProperty = BrushProperty("GroundBrush");
    private static readonly DependencyProperty LabelBrushProperty = BrushProperty("LabelBrush");

    public TrafficChart()
    {
        SetResourceReference(RxBrushProperty, "Chart.Rx");
        SetResourceReference(TxBrushProperty, "Chart.Tx");
        SetResourceReference(GridBrushProperty, "Chart.Grid");
        SetResourceReference(GroundBrushProperty, "Surface.Canvas");
        SetResourceReference(LabelBrushProperty, "Text.Secondary");
    }

    public IReadOnlyList<TrafficSample>? Samples
    {
        get => (IReadOnlyList<TrafficSample>?)GetValue(SamplesProperty);
        set => SetValue(SamplesProperty, value);
    }

    protected override void OnRender(DrawingContext drawingContext)
    {
        var width = ActualWidth;
        var height = ActualHeight;
        if (width < 20 || height < 20)
        {
            return;
        }

        var gridPen = MakePen((Brush?)GetValue(GridBrushProperty), 1);
        drawingContext.DrawRectangle((Brush?)GetValue(GroundBrushProperty), gridPen, new Rect(0, 0, width, height));
        for (var i = 1; i < 4; i++)
        {
            drawingContext.DrawLine(gridPen, new Point(0, height * i / 4), new Point(width, height * i / 4));
        }

        var samples = Samples;
        if (samples is null || samples.Count < 2)
        {
            return;
        }

        // The floor keeps a quiet line flat instead of showing noise as a mountain.
        var max = Math.Max(1024, samples.Max(s => Math.Max(s.RxBytesPerSecond, s.TxBytesPerSecond))) * 1.1;
        drawingContext.DrawGeometry(null, MakePen((Brush?)GetValue(RxBrushProperty)), Line(samples, s => s.RxBytesPerSecond, max, width, height));
        drawingContext.DrawGeometry(null, MakePen((Brush?)GetValue(TxBrushProperty)), Line(samples, s => s.TxBytesPerSecond, max, width, height));

        var label = new FormattedText(
            SpeedFormat.Format(max), CultureInfo.CurrentUICulture, FlowDirection, new Typeface("Segoe UI"), 12, (Brush?)GetValue(LabelBrushProperty) ?? SystemColors.GrayTextBrush,
            VisualTreeHelper.GetDpi(this).PixelsPerDip);
        drawingContext.DrawText(label, new Point(4, 2));
    }

    private static StreamGeometry Line(IReadOnlyList<TrafficSample> samples, Func<TrafficSample, double> value, double max, double width, double height)
    {
        var geometry = new StreamGeometry();
        using (var ctx = geometry.Open())
        {
            // The newest sample sits at the right edge. A full buffer fills the width.
            var step = width / (TrafficSampler.HistoryCapacity - 1);
            for (var i = 0; i < samples.Count; i++)
            {
                var x = width - ((samples.Count - 1 - i) * step);
                var y = height - (value(samples[i]) / max * (height - 4)) - 2;
                if (i == 0)
                {
                    ctx.BeginFigure(new Point(x, y), false, false);
                }
                else
                {
                    ctx.LineTo(new Point(x, y), true, true);
                }
            }
        }

        geometry.Freeze();
        return geometry;
    }

    // The pen is not frozen: a freeze would also freeze the shared brush of the theme.
    private static Pen MakePen(Brush? brush, double thickness = 1.5) =>
        new(brush ?? SystemColors.GrayTextBrush, thickness) { LineJoin = PenLineJoin.Round };

    private static DependencyProperty BrushProperty(string name) => DependencyProperty.Register(
        name, typeof(Brush), typeof(TrafficChart), new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));
}
