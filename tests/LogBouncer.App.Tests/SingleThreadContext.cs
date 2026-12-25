using System.Collections.Concurrent;

namespace LogBouncer.App.Tests;

/// <summary>
/// Runs every posted continuation on one thread, in order, as the app's WPF dispatcher does. xUnit's own context may run
/// two continuations of one test at the same time on different threads, which the app can never do.
/// </summary>
public sealed class SingleThreadContext : SynchronizationContext
{
    private readonly BlockingCollection<(SendOrPostCallback Callback, object? State)> _queue = [];

    public override void Post(SendOrPostCallback d, object? state)
    {
        try
        {
            _queue.Add((d, state));
        }
        catch (InvalidOperationException)
        {
            // The body finished: a fire-and-forget task it left behind still runs, off this context.
            ThreadPool.QueueUserWorkItem(s => d(s), state);
        }
    }

    public override void Send(SendOrPostCallback d, object? state) => throw new NotSupportedException("Send isn't used by the view models.");

    /// <summary>Runs <paramref name="body"/> and every continuation it posts on a dedicated thread until it completes.</summary>
    public static Task RunAsync(Func<Task> body)
    {
        ArgumentNullException.ThrowIfNull(body);
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            var context = new SingleThreadContext();
            SetSynchronizationContext(context);
            try
            {
                var task = body();
                task.ContinueWith(_ => context._queue.CompleteAdding(), TaskScheduler.Default);
                foreach (var (callback, state) in context._queue.GetConsumingEnumerable()) callback(state);
                task.GetAwaiter().GetResult();
                done.SetResult();
            }
            catch (Exception ex)
            {
                done.SetException(ex);
            }
        }) { IsBackground = true, Name = "SingleThreadContext" };
        thread.Start();
        return done.Task;
    }
}
