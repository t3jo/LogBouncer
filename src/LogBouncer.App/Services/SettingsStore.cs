using System.Text.Json;
using System.Text.Json.Serialization;

namespace LogBouncer.App.Services;

/// <summary>
/// What the app remembers between runs. Every property uses <c>set</c>, not <c>init</c>: source-generated JSON sets all init
/// properties, so a key missing from an older file would read as null or 0 instead of the default here.
/// </summary>
public sealed class AppSettings
{
    public int Version { get; set; } = 1;

    /// <summary>Stored by name.</summary>
    [JsonConverter(typeof(JsonStringEnumConverter<AppTheme>))]
    public AppTheme Theme { get; set; } = AppTheme.System;

    /// <summary>Where the folder picker for a scan starts.</summary>
    public string? LastFolder { get; set; }

    public double Width { get; set; } = 1280;
    public double Height { get; set; } = 760;
    public bool IsMaximized { get; set; }
}

/// <summary>The app's theme: <see cref="System"/> follows the Windows light or dark mode, also when it changes.</summary>
public enum AppTheme
{
    System,
    Light,
    Dark,
}

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(AppSettings))]
internal sealed partial class AppSettingsJsonContext : JsonSerializerContext;

/// <summary>JSON through a source-generated context, written to a temp file and then moved into place.</summary>
public sealed class SettingsStore(string folder) : ISettingsStore
{
    public static string DefaultFolder { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "LogBouncer");

    public string FilePath { get; } = Path.Combine(folder, "settings.json");

    public AppSettings Load()
    {
        try
        {
            if (!File.Exists(FilePath)) return new AppSettings();
            using var stream = File.OpenRead(FilePath);
            return JsonSerializer.Deserialize(stream, AppSettingsJsonContext.Default.AppSettings) ?? new AppSettings();
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            // Missing, damaged or unreadable: start from the defaults.
            return new AppSettings();
        }
    }

    public void Save(AppSettings settings)
    {
        var temp = Path.Combine(folder, $"settings.{Guid.NewGuid():N}.tmp");
        try
        {
            Directory.CreateDirectory(folder);
            using (var stream = File.Create(temp))
                JsonSerializer.Serialize(stream, settings, AppSettingsJsonContext.Default.AppSettings);
            File.Move(temp, FilePath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            // Settings are a convenience; failing to save them never interrupts the user.
        }
        finally
        {
            try { if (File.Exists(temp)) File.Delete(temp); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }
}
