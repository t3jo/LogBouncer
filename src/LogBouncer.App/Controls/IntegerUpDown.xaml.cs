using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace LogBouncer.App.Controls;

/// <summary>
/// A whole-number box with ▲▼ buttons. <see cref="Value"/>
/// binds two-way and stays within <see cref="Minimum"/>..<see cref="Maximum"/>; typed text is committed on Enter or
/// focus loss (text that isn't a number reverts), the buttons, Up/Down keys and the wheel step by
/// <see cref="Increment"/>.
/// </summary>
public partial class IntegerUpDown : UserControl
{
    public static readonly DependencyProperty ValueProperty = DependencyProperty.Register(
        nameof(Value), typeof(long), typeof(IntegerUpDown),
        new FrameworkPropertyMetadata(0L, FrameworkPropertyMetadataOptions.BindsTwoWayByDefault, OnValueChanged, CoerceValue));

    public static readonly DependencyProperty MinimumProperty = DependencyProperty.Register(
        nameof(Minimum), typeof(long), typeof(IntegerUpDown), new PropertyMetadata(0L, OnRangeChanged));

    public static readonly DependencyProperty MaximumProperty = DependencyProperty.Register(
        nameof(Maximum), typeof(long), typeof(IntegerUpDown), new PropertyMetadata(long.MaxValue, OnRangeChanged));

    public static readonly DependencyProperty IncrementProperty = DependencyProperty.Register(
        nameof(Increment), typeof(long), typeof(IntegerUpDown), new PropertyMetadata(1L));

    public IntegerUpDown()
    {
        InitializeComponent();
        ShowValue();
    }

    public long Value
    {
        get => (long)GetValue(ValueProperty);
        set => SetValue(ValueProperty, value);
    }

    public long Minimum
    {
        get => (long)GetValue(MinimumProperty);
        set => SetValue(MinimumProperty, value);
    }

    public long Maximum
    {
        get => (long)GetValue(MaximumProperty);
        set => SetValue(MaximumProperty, value);
    }

    public long Increment
    {
        get => (long)GetValue(IncrementProperty);
        set => SetValue(IncrementProperty, value);
    }

    /// <summary>The value kept within the range (a range given upside down counts from its minimum).</summary>
    public static long Coerce(long value, long minimum, long maximum) =>
        value < minimum ? minimum : value > Math.Max(minimum, maximum) ? Math.Max(minimum, maximum) : value;

    /// <summary>A typed whole number: spaces around it and the culture's group separators are allowed, nothing else.</summary>
    public static bool TryParse(string? text, out long value)
    {
        value = 0;
        if (string.IsNullOrWhiteSpace(text)) return false;
        var trimmed = text.Trim();
        return long.TryParse(trimmed, NumberStyles.Integer | NumberStyles.AllowThousands, CultureInfo.CurrentCulture, out value)
               || long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
    }

    /// <summary>One step up or down from <paramref name="value"/>, without overflowing, within the range.</summary>
    public static long Step(long value, long increment, int direction, long minimum, long maximum)
    {
        long delta = Math.Abs(increment) * Math.Sign(direction);
        long next = delta > 0 && value > long.MaxValue - delta ? long.MaxValue
                  : delta < 0 && value < long.MinValue - delta ? long.MinValue
                  : value + delta;
        return Coerce(next, minimum, maximum);
    }

    private static object CoerceValue(DependencyObject d, object baseValue) =>
        d is IntegerUpDown u && baseValue is long v ? Coerce(v, u.Minimum, u.Maximum) : baseValue;

    private static void OnValueChanged(DependencyObject d, DependencyPropertyChangedEventArgs e) => ((IntegerUpDown)d).ShowValue();

    private static void OnRangeChanged(DependencyObject d, DependencyPropertyChangedEventArgs e) => d.CoerceValue(ValueProperty);

    private void ShowValue() => Box.Text = Value.ToString(CultureInfo.InvariantCulture);

    /// <summary>Takes the typed text: a number becomes the value (kept in range), anything else shows the value again.</summary>
    private void Commit()
    {
        if (TryParse(Box.Text, out var typed)) Value = Coerce(typed, Minimum, Maximum);
        ShowValue(); // also rewrites "007" or an out-of-range number as the value it became
    }

    private void StepBy(int direction)
    {
        Commit();
        Value = Step(Value, Increment, direction, Minimum, Maximum);
        Box.CaretIndex = Box.Text.Length;
    }

    private void OnUpClick(object sender, RoutedEventArgs e) => StepBy(+1);

    private void OnDownClick(object sender, RoutedEventArgs e) => StepBy(-1);

    private void OnBoxLostFocus(object sender, KeyboardFocusChangedEventArgs e) => Commit();

    private void OnBoxPreviewKeyDown(object sender, KeyEventArgs e)
    {
        switch (e.Key)
        {
            case Key.Enter:
                Commit();
                Box.SelectAll();
                e.Handled = true;
                break;
            case Key.Up:
                StepBy(+1);
                e.Handled = true;
                break;
            case Key.Down:
                StepBy(-1);
                e.Handled = true;
                break;
        }
    }

    private void OnBoxMouseWheel(object sender, MouseWheelEventArgs e)
    {
        // Only while the box has focus: a wheel turn over an unfocused box scrolls the settings panel as before.
        if (!Box.IsKeyboardFocusWithin || e.Delta == 0) return;
        StepBy(e.Delta > 0 ? +1 : -1);
        e.Handled = true;
    }
}
