using System.Windows;
using System.Windows.Media;

namespace LogBouncer.App.Services;

/// <summary>
/// The theme chosen in Settings: call <see cref="Apply"/> before the first window shows and after every save. System follows
/// Windows, also while the app runs. The title bar always follows Windows.
/// </summary>
public static class ThemeService
{
    public static ThemeMode ModeOf(AppTheme theme) => theme switch
    {
        AppTheme.Light => ThemeMode.Light,
        AppTheme.Dark => ThemeMode.Dark,
        _ => ThemeMode.System,
    };

    public static void Apply(AppTheme theme)
    {
        if (Application.Current is not { } app) return;
        if (!app.Dispatcher.CheckAccess())
        {
            app.Dispatcher.Invoke(() => Apply(theme));
            return;
        }
        var mode = ModeOf(theme);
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
