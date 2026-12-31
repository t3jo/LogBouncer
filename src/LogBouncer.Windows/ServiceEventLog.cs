using System.Diagnostics;
using LogBouncer.Core.Watching;

namespace LogBouncer.Windows;

/// <summary>Writes LogBouncer's own entries to the Windows Event Log. Install.ps1 registers the source.</summary>
public sealed class ServiceEventLog(string source) : IServiceEventLog
{
    public void Write(ServiceEvent id, ServiceEventLevel level, string text) => EventLog.WriteEntry(source, text, level switch
    {
        ServiceEventLevel.Error => EventLogEntryType.Error,
        ServiceEventLevel.Warning => EventLogEntryType.Warning,
        _ => EventLogEntryType.Information,
    }, (int)id);
}
