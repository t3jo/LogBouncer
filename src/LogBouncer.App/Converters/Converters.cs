using System.Collections;
using System.Globalization;
using System.Windows;
using System.Windows.Data;
using LogBouncer.App.Services;

namespace LogBouncer.App.Converters;

/// <summary>
/// Visible when the value is "truthy": true, a number above zero, a non-empty string or collection, or any other non-null
/// object. <see cref="Invert"/> flips it.
/// </summary>
public sealed class VisibilityConverter : IValueConverter
{
    public bool Invert { get; set; }

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        bool truthy = value switch
        {
            null => false,
            bool b => b,
            int n => n > 0,
            long n => n > 0,
            string s => s.Length > 0,
            ICollection c => c.Count > 0,
            _ => true,
        };
        return truthy ^ Invert ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class InverseBooleanConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value is not true;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => value is not true;
}

/// <summary>A UTC time as local time, or with <see cref="Utc"/> as UTC, for the tooltip.</summary>
public sealed class TimeConverter : IValueConverter
{
    public bool Utc { get; set; }

    // Not the culture WPF passes: that is always US English unless every window sets its language.
    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value is not DateTime time ? null
        : Utc ? T.Get("Common_Utc", time.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)) : T.Time(time);

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class NumberConverter : IValueConverter
{
    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value is null ? null : T.Number(System.Convert.ToInt64(value, CultureInfo.InvariantCulture));

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

/// <summary>The name of an icon ("Icon20.Bans") as its drawing.</summary>
public sealed class IconConverter : IValueConverter
{
    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value is string key ? Application.Current.TryFindResource(key) : null;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}
