using System.Windows;
using LogBouncer.App.Services;

namespace LogBouncer.App.Tests;

public class ThemeServiceTests
{
    /// <summary>A new Server 2019 has neither value. Windows is light there, but WPF would choose dark.</summary>
    [Theory]
    [InlineData(null, null, "Light")]
    [InlineData(0, null, "System")]
    [InlineData(1, null, "System")]
    [InlineData(null, 0, "System")]
    [InlineData(null, 1, "System")]
    [InlineData(1, 0, "System")]
    [InlineData("0", null, "Light")]
    public void Same_as_Windows_is_light_when_Windows_does_not_say(object? apps, object? system, string expected) =>
        Assert.Equal(new ThemeMode(expected), ThemeService.ModeOf(AppTheme.System, Windows(apps, system)));

    [Fact]
    public void A_chosen_theme_does_not_depend_on_Windows()
    {
        foreach (int? value in new int?[] { null, 0, 1 })
        {
            Assert.Equal(ThemeMode.Light, ThemeService.ModeOf(AppTheme.Light, Windows(value, value)));
            Assert.Equal(ThemeMode.Dark, ThemeService.ModeOf(AppTheme.Dark, Windows(value, value)));
        }
    }

    private static Func<string, object?> Windows(object? apps, object? system) => name => name switch
    {
        "AppsUseLightTheme" => apps,
        "SystemUsesLightTheme" => system,
        _ => throw new ArgumentException(name),
    };
}
