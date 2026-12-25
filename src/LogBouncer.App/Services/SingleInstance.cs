using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;

namespace LogBouncer.App.Services;

/// <summary>
/// One running copy at a time: two would each save the whole settings file, the last save undoing the other's changes. The first
/// start owns a named mutex (<c>Local\</c>: this Windows session) and listens on a named pipe only this user can open; a second
/// start asks it to come forward and exits before any window opens. In App.OnStartup, before anything else:
/// <code>
/// _instance = SingleInstance.TryAcquire();
/// if (_instance is null) { await SingleInstance.SendAsync(""); Shutdown(); return; }
/// ...
/// _instance.Listen(message => Dispatcher.InvokeAsync(() => BringForwardAsync(window, message)).Task.Unwrap());
/// </code>
/// Call <c>AllowSetForegroundWindow(-1)</c> before SendAsync, or Windows won't let the first copy come to the front. Dispose the
/// guard last in OnExit.
/// </summary>
public sealed class SingleInstance : IDisposable
{
    public const string DefaultName = "LogBouncer.App";

    /// <summary>How long a second start waits for the running LogBouncer to take its message.</summary>
    internal static readonly TimeSpan SendLimit = TimeSpan.FromSeconds(5);

    /// <summary>A message longer than this is not a path: it is dropped.</summary>
    private const int MaxMessageBytes = 32 * 1024;

    private readonly Mutex _mutex;
    private readonly string _pipeName;
    private CancellationTokenSource? _listening;

    private SingleInstance(Mutex mutex, string pipeName)
    {
        _mutex = mutex;
        _pipeName = pipeName;
    }

    /// <summary>The pipe of <paramref name="name"/> for this Windows user.</summary>
    internal static string PipeName(string name) => $"{name}.{WindowsIdentity.GetCurrent().User?.Value ?? "user"}";

    /// <summary>The guard when this is the first LogBouncer of the session; null when one already runs.</summary>
    /// <remarks>The mutex is never owned (ownership is tied to a thread): the named object lives while a handle to it is
    /// open, which is all the guard needs.</remarks>
    public static SingleInstance? TryAcquire(string name = DefaultName)
    {
        var mutex = new Mutex(initiallyOwned: false, $@"Local\{name}", out bool created);
        if (created) return new SingleInstance(mutex, PipeName(name));
        mutex.Dispose();
        return null;
    }

    /// <summary>
    /// Listens until disposed: each message (empty: "come forward") goes to <paramref name="onMessage"/>.
    /// One connection at a time; a failing connection never stops the loop.
    /// </summary>
    public void Listen(Func<string, Task> onMessage)
    {
        ArgumentNullException.ThrowIfNull(onMessage);
        _listening?.Cancel();
        var cts = _listening = new CancellationTokenSource();
        _ = ListenAsync(onMessage, cts.Token);
    }

    private async Task ListenAsync(Func<string, Task> onMessage, CancellationToken cancellationToken)
    {
        bool first = true;
        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream server;
            try
            {
                // CurrentUserOnly: only this Windows user may connect. FirstPipeInstance at first, so another program can't
                // have taken the name before LogBouncer.
                server = new NamedPipeServerStream(_pipeName, PipeDirection.In, 1, PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None));
                first = false;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return; // without its pipe the guard still holds: a second start says LogBouncer is already running
            }
            await using (server.ConfigureAwait(false))
            {
                string? message = null;
                try
                {
                    await server.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
                    message = await ReadAsync(server, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (IOException)
                {
                    // a broken connection: wait for the next one
                }
                if (message is not null)
                {
                    try
                    {
                        await onMessage(message).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is IOException or InvalidOperationException or UnauthorizedAccessException)
                    {
                        // the running LogBouncer reports its own failures; the loop goes on
                    }
                }
            }
        }
    }

    private static async Task<string?> ReadAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(SendLimit);
        var buffer = new MemoryStream();
        var chunk = new byte[4096];
        int read;
        while ((read = await stream.ReadAsync(chunk, limit.Token).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > MaxMessageBytes) return null;
            buffer.Write(chunk, 0, read);
        }
        return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length).Trim();
    }

    /// <summary>A second start's message to the running LogBouncer; false when it couldn't be delivered in time.</summary>
    public static async Task<bool> SendAsync(string message, string name = DefaultName, TimeSpan? limit = null)
    {
        using var cts = new CancellationTokenSource(limit ?? SendLimit);
        try
        {
            // CurrentUserOnly on the client: the pipe must belong to this user, so a path never goes to another program.
            await using var client = new NamedPipeClientStream(".", PipeName(name), PipeDirection.Out, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            await client.ConnectAsync(cts.Token).ConfigureAwait(false);
            var bytes = Encoding.UTF8.GetBytes(message);
            await client.WriteAsync(bytes, cts.Token).ConfigureAwait(false);
            await client.FlushAsync(cts.Token).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or UnauthorizedAccessException or TimeoutException)
        {
            return false;
        }
    }

    /// <summary>Stops taking messages (LogBouncer is closing); the guard itself holds until <see cref="Dispose"/>, so a start
    /// during the close never runs beside the closing one.</summary>
    public void StopListening()
    {
        _listening?.Cancel();
        _listening = null;
    }

    public void Dispose()
    {
        StopListening();
        _mutex.Dispose();
    }
}
