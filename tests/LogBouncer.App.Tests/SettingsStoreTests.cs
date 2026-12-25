using LogBouncer.App.Services;

namespace LogBouncer.App.Tests;

public sealed class SettingsStoreTests : IDisposable
{
    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory("logbouncer-app-tests-");

    public void Dispose() => _folder.Delete(recursive: true);

    [Fact]
    public void Settings_are_kept_and_a_damaged_or_older_file_gives_defaults()
    {
        var store = new SettingsStore(_folder.FullName);
        Assert.Equal(AppTheme.System, store.Load().Theme);
        store.Save(new AppSettings { Theme = AppTheme.Dark, LastFolder = @"C:\logs", Width = 900 });
        Assert.Equal((AppTheme.Dark, @"C:\logs", 900), (store.Load().Theme, store.Load().LastFolder, store.Load().Width));
        File.WriteAllText(store.FilePath, """{ "Theme": "Light" }""");
        Assert.Equal((AppTheme.Light, 1280), (store.Load().Theme, store.Load().Width));
        File.WriteAllText(store.FilePath, "{ oops");
        Assert.Equal(AppTheme.System, store.Load().Theme);
        Assert.Single(_folder.GetFiles());
    }
}
