using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;

namespace LogBouncer.App.Services;

/// <summary>
/// The theme chosen in Settings: call <see cref="Apply"/> before the first window shows and after every save. System follows
/// Windows, also while the app runs. The title bar always follows Windows.
/// </summary>
public static class ThemeService
{
    private const string Personalize = @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";

    private static AppTheme _theme = AppTheme.System;

    /// <summary>
    /// <paramref name="windows"/> reads a value of Windows' colour settings. A new Server 2019 has none of them and is light,
    /// but WPF takes dark then.
    /// </summary>
    public static ThemeMode ModeOf(AppTheme theme, Func<string, object?> windows) => theme switch
    {
        AppTheme.Light => ThemeMode.Light,
        AppTheme.Dark => ThemeMode.Dark,
        _ when windows("AppsUseLightTheme") is not int && windows("SystemUsesLightTheme") is not int => ThemeMode.Light,
        _ => ThemeMode.System,
    };

    /// <summary>Call once. WPF follows Windows only in System mode, not while Light stands in for missing values.</summary>
    public static void FollowWindows() => SystemEvents.UserPreferenceChanged += (_, _) => Apply(_theme);

    public static void Apply(AppTheme theme)
    {
        if (Application.Current is not { } app) return;
        if (!app.Dispatcher.CheckAccess())
        {
            app.Dispatcher.Invoke(() => Apply(theme));
            return;
        }
        _theme = theme;
        var mode = ModeOf(theme, name => Registry.GetValue(Personalize, name, null));
        if (app.ThemeMode == mode) return;
        app.ThemeMode = mode;
        foreach (Window window in app.Windows) Redraw(window);
    }

    // Controls that look theme brushes up in OnRender keep the old colours until they draw again.
    private static void Redraw(DependencyObject element)
    {
        if (element is UIElement ui) ui.InvalidateVisual();
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(element); i++) Redraw(VisualTreeHelper.GetChild(element, i));
    }
}
