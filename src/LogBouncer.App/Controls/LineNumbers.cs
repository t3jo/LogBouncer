using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;

namespace LogBouncer.App.Controls;

/// <summary>The line numbers of a <see cref="TextBox"/> that doesn't wrap. It stands to the left of the box and scrolls with it.</summary>
public sealed class LineNumbers : FrameworkElement
{
    public static readonly DependencyProperty TargetProperty = DependencyProperty.Register(nameof(Target), typeof(TextBox), typeof(LineNumbers),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender, (d, e) => ((LineNumbers)d).Follow((TextBox?)e.OldValue, (TextBox?)e.NewValue)));

    public static readonly DependencyProperty ForegroundProperty = TextElement.ForegroundProperty.AddOwner(typeof(LineNumbers),
        new FrameworkPropertyMetadata(SystemColors.ControlTextBrush, FrameworkPropertyMetadataOptions.Inherits | FrameworkPropertyMetadataOptions.AffectsRender));

    public TextBox? Target { get => (TextBox?)GetValue(TargetProperty); set => SetValue(TargetProperty, value); }
    public Brush Foreground { get => (Brush)GetValue(ForegroundProperty); set => SetValue(ForegroundProperty, value); }

    private bool _waits;

    private void Follow(TextBox? before, TextBox? now)
    {
        before?.RemoveHandler(ScrollViewer.ScrollChangedEvent, (ScrollChangedEventHandler)OnChanged);
        // Raised when the text grows or shrinks, too.
        now?.AddHandler(ScrollViewer.ScrollChangedEvent, (ScrollChangedEventHandler)OnChanged);
    }

    private void OnChanged(object sender, ScrollChangedEventArgs e) => InvalidateVisual();

    /// <summary>
    /// The numbers can get their place before the text has its new one, such as when the height changes while the box is scrolled
    /// down. Then the box has no lines yet, and asking for one fails, again with every try. So this waits for the layout, once.
    /// </summary>
    private void DrawAfterLayout()
    {
        if (_waits) return;
        _waits = true;
        LayoutUpdated += OnLayoutUpdated;
    }

    private void OnLayoutUpdated(object? sender, EventArgs e)
    {
        LayoutUpdated -= OnLayoutUpdated;
        InvalidateVisual();
    }

    protected override void OnRender(DrawingContext dc)
    {
        if (Target is not { IsLoaded: true } box) return;
        if (box.LineCount <= 0)
        {
            DrawAfterLayout();
            return;
        }
        _waits = false;
        if (box.GetFirstVisibleLineIndex() is not (>= 0 and var first)) return;
        dc.PushClip(new RectangleGeometry(new Rect(RenderSize)));
        var face = new Typeface(box.FontFamily, box.FontStyle, box.FontWeight, box.FontStretch);
        for (var line = first; line <= box.GetLastVisibleLineIndex(); line++)
        {
            var place = box.GetRectFromCharacterIndex(box.GetCharacterIndexFromLineIndex(line));
            if (place.IsEmpty) continue;
            var text = new FormattedText((line + 1).ToString(CultureInfo.CurrentCulture), CultureInfo.CurrentCulture, FlowDirection.LeftToRight, face, box.FontSize, Foreground, VisualTreeHelper.GetDpi(this).PixelsPerDip);
            dc.DrawText(text, new Point(ActualWidth - text.Width, box.TranslatePoint(place.TopLeft, this).Y));
        }
        dc.Pop();
    }
}
