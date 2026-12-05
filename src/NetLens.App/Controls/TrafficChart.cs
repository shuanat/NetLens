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

    private static readonly Pen RxPen = MakePen(Color.FromRgb(0x15, 0x65, 0xC0));
    private static readonly Pen TxPen = MakePen(Color.FromRgb(0xEF, 0x6C, 0x00));
    private static readonly Pen GridPen = MakePen(Color.FromRgb(0xDD, 0xDD, 0xDD), 1);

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

        drawingContext.DrawRectangle(Brushes.White, GridPen, new Rect(0, 0, width, height));
        for (var i = 1; i < 4; i++)
        {
            drawingContext.DrawLine(GridPen, new Point(0, height * i / 4), new Point(width, height * i / 4));
        }

        var samples = Samples;
        if (samples is null || samples.Count < 2)
        {
            return;
        }

        // The floor keeps a quiet line flat instead of showing noise as a mountain.
        var max = Math.Max(1024, samples.Max(s => Math.Max(s.RxBytesPerSecond, s.TxBytesPerSecond))) * 1.1;
        drawingContext.DrawGeometry(null, RxPen, Line(samples, s => s.RxBytesPerSecond, max, width, height));
        drawingContext.DrawGeometry(null, TxPen, Line(samples, s => s.TxBytesPerSecond, max, width, height));

        var label = new FormattedText(
            SpeedFormat.Format(max), CultureInfo.CurrentUICulture, FlowDirection, new Typeface("Segoe UI"), 11, Brushes.Gray,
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

    private static Pen MakePen(Color color, double thickness = 1.5)
    {
        var pen = new Pen(new SolidColorBrush(color), thickness) { LineJoin = PenLineJoin.Round };
        pen.Freeze();
        return pen;
    }
}
