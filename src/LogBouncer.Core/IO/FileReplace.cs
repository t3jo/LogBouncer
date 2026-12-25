using System.Text;

namespace LogBouncer.Core.IO;

/// <summary>
/// Writes a file in one step: a temporary file beside it, renamed over it. Windows refuses to rename over a file that another
/// program has open, so that is tried again for about a second. On failure the file stays as it was.
/// </summary>
internal static class FileReplace
{
    private static readonly int[] Delays = [10, 20, 40, 80, 120, 160, 200, 250];

    private const int SharingViolation = unchecked((int)0x80070020);
    private const int LockViolation = unchecked((int)0x80070021);

    public static void Write(string path, string text, bool withBom)
    {
        var temp = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write))
            {
                using (var writer = new StreamWriter(stream, new UTF8Encoding(withBom), leaveOpen: true)) writer.Write(text);
                stream.Flush(flushToDisk: true);
            }
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    File.Move(temp, path, overwrite: true);
                    return;
                }
                catch (Exception ex) when (attempt < Delays.Length && IsTransient(ex) && IsHeldOpen(path))
                {
                    Thread.Sleep(Delays[attempt]);
                }
            }
        }
        finally
        {
            try { File.Delete(temp); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    /// <summary>A read-only file refuses for good, so it fails at once.</summary>
    private static bool IsHeldOpen(string path)
    {
        try
        {
            return (File.GetAttributes(path) & (FileAttributes.ReadOnly | FileAttributes.Directory)) == 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool IsTransient(Exception ex) =>
        ex is UnauthorizedAccessException || (ex is IOException io && io.HResult is SharingViolation or LockViolation);
}
