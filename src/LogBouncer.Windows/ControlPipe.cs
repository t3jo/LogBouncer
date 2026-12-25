using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using LogBouncer.Core.Control;
using LogBouncer.Core.Text;
using Microsoft.Extensions.Logging;

namespace LogBouncer.Windows;

/// <summary>Answers logbouncer and the app. Only administrators on this machine can connect.</summary>
public sealed class ControlPipeServer(string name, Func<ControlRequest, CancellationToken, Task<ControlResponse>> answer, ILogger logger)
{
    private const int MaxClients = 4;
    private static readonly TimeSpan ReadTimeout = TimeSpan.FromSeconds(10), AnswerTimeout = TimeSpan.FromMinutes(2), RetryAfter = TimeSpan.FromSeconds(10);

    /// <summary>For tests, which run without administrator rights.</summary>
    internal SecurityIdentifier? AlsoAllow { get; init; }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        using var free = new SemaphoreSlim(MaxClients);
        var first = true;
        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            await free.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                // FirstPipeInstance fails when another program already owns the name.
                pipe = NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, MaxClients + 1, PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None), 0, 0, Security(AlsoAllow));
                first = false;
                await pipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
                _ = ServeAsync(pipe, free, cancellationToken);
            }
            catch (Exception ex)
            {
                if (pipe is not null) await pipe.DisposeAsync().ConfigureAwait(false);
                free.Release();
                if (cancellationToken.IsCancellationRequested) return;
                if (ex is not (IOException or UnauthorizedAccessException)) throw;
                if (pipe is not null)
                {
                    // A client hung up before it was waited for. The next one mustn't wait for that.
                    logger.LogDebug(ex, "A client went away before it was served");
                    continue;
                }
                logger.LogWarning(ex, "The pipe for logbouncer can't be opened; trying again");
                await Task.Delay(RetryAfter, cancellationToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
        }
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, SemaphoreSlim free, CancellationToken cancellationToken)
    {
        try
        {
            await using (pipe.ConfigureAwait(false))
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(ReadTimeout);
                var request = await ControlProtocol.ReadRequestAsync(pipe, timeout.Token).ConfigureAwait(false);
                timeout.CancelAfter(AnswerTimeout);
                await ControlProtocol.WriteAsync(pipe, await answer(request, timeout.Token).ConfigureAwait(false), timeout.Token).ConfigureAwait(false);
                // The client closes first; until then its answer may still be in the pipe.
                await pipe.ReadAsync(new byte[1], timeout.Token).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException or ObjectDisposedException)
        {
            logger.LogDebug(ex, "A client went away or sent something that can't be read");
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Answering a client failed");
        }
        finally
        {
            try { free.Release(); }
            catch (ObjectDisposedException) { } // the service is stopping
        }
    }

    internal static PipeSecurity Security(SecurityIdentifier? alsoAllow = null)
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(SecureFolder.Administrators, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(SecureFolder.LocalSystem, PipeAccessRights.FullControl, AccessControlType.Allow));
        if (alsoAllow is null) security.SetOwner(SecureFolder.Administrators);
        else security.AddAccessRule(new PipeAccessRule(alsoAllow, PipeAccessRights.FullControl, AccessControlType.Allow));
        return security;
    }
}

public enum Unavailable { NotRunning, NoRights, NoAnswer, OtherVersion, BrokeOff, Impostor }

public sealed class ServiceUnavailableException(Unavailable reason, Exception? inner = null) : Exception(Texts.Get("Service_" + reason), inner)
{
    public Unavailable Reason => reason;
}

/// <summary>Asks the running service.</summary>
public sealed class ControlPipeClient(string name = ControlProtocol.PipeName)
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(3);

    /// <summary>The service may be reading a large log first.</summary>
    private static readonly TimeSpan AnswerTimeout = TimeSpan.FromMinutes(2);

    internal SecurityIdentifier? AlsoTrust { get; init; }

    public async Task<ControlResponse> AskAsync(ControlRequest request, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(AnswerTimeout);
        try
        {
            // Anonymous: a program that only pretends to be the service can't act in the caller's name.
            var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Anonymous);
            await using (pipe.ConfigureAwait(false))
            {
                await pipe.ConnectAsync(ConnectTimeout, timeout.Token).ConfigureAwait(false);
                if (pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !(SecureFolder.IsTrusted(owner) || owner == AlsoTrust))
                    throw new ServiceUnavailableException(Unavailable.Impostor);
                await ControlProtocol.WriteAsync(pipe, request, timeout.Token).ConfigureAwait(false);
                return await ControlProtocol.ReadResponseAsync(pipe, timeout.Token).ConfigureAwait(false);
            }
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new ServiceUnavailableException(Unavailable.NoRights, ex);
        }
        catch (TimeoutException ex)
        {
            throw new ServiceUnavailableException(Unavailable.NotRunning, ex);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new ServiceUnavailableException(Unavailable.NoAnswer, ex);
        }
        catch (InvalidDataException ex)
        {
            throw new ServiceUnavailableException(Unavailable.OtherVersion, ex);
        }
        catch (IOException ex)
        {
            throw new ServiceUnavailableException(Unavailable.BrokeOff, ex);
        }
    }
}
