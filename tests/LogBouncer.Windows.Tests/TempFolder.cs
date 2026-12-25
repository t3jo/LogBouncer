namespace LogBouncer.Windows.Tests;

/// <summary>A temporary folder per test class; <see cref="Dispose"/> deletes it.</summary>
internal sealed class TempFolder : IDisposable
{
    public string Dir { get; } = Directory.CreateTempSubdirectory("logbouncer-tests-").FullName;

    public string Path(string name) => System.IO.Path.Combine(Dir, name);

    /// <summary>Writes a file in the folder and returns its path.</summary>
    public string WriteBytes(string name, byte[] bytes)
    {
        string path = Path(name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(Dir, recursive: true);
        }
        catch (IOException)
        {
        }
    }
}
