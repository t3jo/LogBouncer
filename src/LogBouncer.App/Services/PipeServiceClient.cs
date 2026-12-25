using LogBouncer.Core.Control;
using LogBouncer.Windows;

namespace LogBouncer.App.Services;

/// <summary>The real service, over its named pipe. Connecting can block for a moment, so it happens on another thread.</summary>
public sealed class PipeServiceClient(ControlPipeClient pipe) : IServiceClient
{
    public Task<ControlResponse> AskAsync(ControlRequest request, CancellationToken cancellationToken) => Task.Run(async () =>
    {
        try
        {
            return await pipe.AskAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not (ServiceUnavailableException or OperationCanceledException))
        {
            throw new ServiceUnavailableException(Unavailable.BrokeOff, ex);
        }
    }, cancellationToken);
}
