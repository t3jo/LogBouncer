using System.Windows;
using System.Windows.Documents;
using System.Windows.Media;

namespace LogBouncer.App.Controls;

/// <summary>
/// One icon of <c>Themes/Icons.xaml</c>: a filled shape drawn for a <see cref="Grid"/> px square (16 or 20, the <c>Icon16.*</c>
/// or <c>Icon20.*</c> resource), in the inherited text colour, so theme brushes and accent buttons tint it like text. It is
/// sharpest when <see cref="Size"/> equals <see cref="Grid"/>. A transparent box under the shape makes the whole icon hit-test.
/// </summary>
public sealed class VectorIcon : FrameworkElement
{
    public static readonly DependencyProperty DataProperty = DependencyProperty.Register(nameof(Data), typeof(Geometry), typeof(VectorIcon),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty GridProperty = DependencyProperty.Register(nameof(Grid), typeof(double), typeof(VectorIcon),
        new FrameworkPropertyMetadata(16.0, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty SizeProperty = DependencyProperty.Register(nameof(Size), typeof(double), typeof(VectorIcon),
        new FrameworkPropertyMetadata(16.0, FrameworkPropertyMetadataOptions.AffectsMeasure | FrameworkPropertyMetadataOptions.AffectsRender));

    /// <summary>The text foreground, inherited like a TextBlock's (a button's disabled state reaches the icon too).</summary>
    public static readonly DependencyProperty ForegroundProperty = TextElement.ForegroundProperty.AddOwner(typeof(VectorIcon),
        new FrameworkPropertyMetadata(SystemColors.ControlTextBrush, FrameworkPropertyMetadataOptions.Inherits | FrameworkPropertyMetadataOptions.AffectsRender));

    /// <summary>The shape, on a <see cref="Grid"/> px square (an <c>Icon16.*</c> or <c>Icon20.*</c> resource).</summary>
    public Geometry? Data { get => (Geometry?)GetValue(DataProperty); set => SetValue(DataProperty, value); }

    /// <summary>The pixel grid <see cref="Data"/> was drawn for: 16 for <c>Icon16.*</c>, 20 for <c>Icon20.*</c>.</summary>
    public double Grid { get => (double)GetValue(GridProperty); set => SetValue(GridProperty, value); }

    /// <summary>The rendered width and height in device-independent pixels.</summary>
    public double Size { get => (double)GetValue(SizeProperty); set => SetValue(SizeProperty, value); }

    public Brush? Foreground { get => (Brush?)GetValue(ForegroundProperty); set => SetValue(ForegroundProperty, value); }

    static VectorIcon()
    {
        FocusableProperty.OverrideMetadata(typeof(VectorIcon), new FrameworkPropertyMetadata(false));
    }

    protected override Size MeasureOverride(Size availableSize) => new(Size, Size);

    protected override void OnRender(DrawingContext dc)
    {
        dc.DrawRectangle(Brushes.Transparent, null, new Rect(RenderSize));
        if (Data is not { } data || Foreground is not { } brush || Size <= 0 || Grid <= 0) return;
        // Centred in the space given (an icon stretched by its parent keeps its size).
        dc.PushTransform(new TranslateTransform((RenderSize.Width - Size) / 2, (RenderSize.Height - Size) / 2));
        var scale = Size / Grid;
        if (scale != 1) dc.PushTransform(new ScaleTransform(scale, scale));
        dc.DrawGeometry(brush, null, data);
        if (scale != 1) dc.Pop();
        dc.Pop();
    }
}
