using System.Globalization;
using LogBouncer.Core.Control;
using LogBouncer.Core.Detection;
using LogBouncer.Core.Following;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Text;
using LogBouncer.Windows;

namespace LogBouncer.Cli;

/// <summary>The commands that ask the running service.</summary>
internal static partial class CommandLine
{
    /// <summary>For trying things out: the pipe of a service that runs in a console with --pipe.</summary>
    private const string PipeVariable = "LOGBOUNCER_PIPE";

    /// <summary>Tests replace it.</summary>
    internal static Func<ControlRequest, CancellationToken, ControlResponse> Service { get; set; } = (request, cancellationToken) =>
        new ControlPipeClient(Environment.GetEnvironmentVariable(PipeVariable) is { Length: > 0 } name ? name : ControlProtocol.PipeName)
            .AskAsync(request, cancellationToken).GetAwaiter().GetResult();

    private static int Bans(string[] args, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        var request = new ControlRequest { Command = ControlCommand.Bans };
        bool json = false, mask = false;
        for (var i = 0; i < args.Length; i++)
        {
            string Value() => i + 1 < args.Length ? args[++i] : throw new UsageException($"{args[i]} needs a value.");
            switch (args[i])
            {
                case "--observed": request.Observed = true; break;
                case "--json": json = true; break;
                case "--mask": mask = true; break;
                case "--since": request.SinceUtc = ParseSince(Value(), DateTime.UtcNow); break;
                case "--top": request.Top = ParseTop(Value()); break;
                default: throw new UsageException($"Unknown option: {args[i]}");
            }
        }
        return Ask(request, output, error, cancellationToken, json, mask);
    }

    private static int Ban(string ip, string[] args, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        var request = new ControlRequest { Command = ControlCommand.Ban, Ip = ip, Seconds = 24 * 3600 };
        for (var i = 0; i < args.Length; i++)
        {
            string Value() => i + 1 < args.Length ? args[++i] : throw new UsageException($"{args[i]} needs a value.");
            switch (args[i])
            {
                case "--for":
                    request.Seconds = Durations.TryParse(Value(), out var length) && length >= BanManager.MinByHand && length <= BanManager.MaxByHand
                        ? (long)length.TotalSeconds : throw new UsageException("--for must be a time from 1m to 365d, such as 12h or 7d.");
                    break;
                case "--note": request.Note = Value(); break;
                default: throw new UsageException($"Unknown option: {args[i]}");
            }
        }
        return Ask(request, output, error, cancellationToken);
    }

    private static int Ask(ControlRequest request, TextWriter output, TextWriter error, CancellationToken cancellationToken, bool json = false, bool mask = false)
    {
        if (request.Command is ControlCommand.Ban or ControlCommand.Unban && !IpKey.TryParse(request.Ip, out _)) throw new UsageException($"Not an IP address: {request.Ip}");
        ControlResponse response;
        try
        {
            response = Service(request, cancellationToken);
        }
        catch (ServiceUnavailableException ex)
        {
            error.WriteLine(ex.Message);
            return Failed;
        }
        if (response.Error is not null)
        {
            error.WriteLine(response.Error);
            return Failed;
        }
        if (response.Message is not null) output.WriteLine(response.Message);
        if (response.Status is not null) WriteStatus(response.Status, output);
        if (response.Bans is { } bans)
        {
            if (mask) bans = bans.Masked();
            if (json) output.WriteLine(bans.ToJson());
            else WriteBans(bans, request, output);
        }
        return Ok;
    }

    private static void WriteStatus(ServiceStatus s, TextWriter o)
    {
        o.WriteLine($"LogBouncer {s.Version}, running since {Time(s.StartedUtc)} UTC");
        o.WriteLine();
        if (s.Problems.Count == 0) o.WriteLine("All is well.");
        else
        {
            o.WriteLine("Needs attention:");
            foreach (var problem in s.Problems) o.WriteLine($"  - {problem}");
        }
        o.WriteLine();
        if (s.PausedSinceUtc is { } paused) o.WriteLine($"Paused since:     {Time(paused)} UTC ({s.PauseReason})");
        o.WriteLine($"Banned now:       {N(s.ActiveBans)}{(s.WaitingBans > 0 ? $", {N(s.WaitingBans)} waiting" : "")}");
        o.WriteLine($"New bans today:   {N(s.BansToday)}, and {N(s.ObservedToday)} by rules that only observe");
        o.WriteLine($"Rules that ban:   {(s.EnforcedRules.Count == 0 ? "none" : string.Join(", ", s.EnforcedRules))}");
        o.WriteLine($"Rules observing:  {s.ObservedRules}");
        o.WriteLine($"Requests read:    {N(s.Requests)}");
        foreach (var name in s.ProtectedNames) o.WriteLine($"Never banned:     {name.Name} ({(name.Addresses.Count == 0 ? "no address known" : string.Join(", ", name.Addresses))})");
        if (s.Sites.Count > 0)
        {
            o.WriteLine();
            ReportWriter.Table(o, ["Site", "Last request (UTC)", "Log folder"], s.Sites.Select(site => new[] { site.Site, site.LastRequestUtc is { } last ? Time(last) : "none yet", site.Path }));
        }
        if (s.EventSources.Count > 0)
        {
            o.WriteLine();
            ReportWriter.Table(o, ["Event Log", "Last failed sign-in (UTC)", "Read", "Without address", "Log"], s.EventSources.Select(e => new[]
            {
                e.Source, e.LastEventUtc is { } last ? Time(last) : "none yet", N(e.Events), N(e.NoAddress),
                e.Error is not null ? $"{e.Log} (can't be read)" : e.State switch { EventLogState.Missing => $"{e.Log} (not on this computer)", EventLogState.Off => $"{e.Log} (switched off)", _ => e.Log },
            }));
        }
        if (s.Skipped.Count > 0)
        {
            o.WriteLine();
            o.WriteLine("Reached a limit in the last 24 hours, but not banned:");
            ReportWriter.Table(o, ["IP", "Times", "Rule", "Why"], s.Skipped.Select(x => new[] { x.Ip, N(x.Count), x.Rule, Texts.Get("Skip_" + x.Reason) }));
        }
    }

    private static void WriteBans(BanList list, ControlRequest request, TextWriter o)
    {
        if (list.Bans.Count == 0)
        {
            o.WriteLine(request.Observed ? "Nobody would be banned." : "Nobody is banned.");
            return;
        }
        ReportWriter.Table(o, ["IP", request.Observed ? "Would be banned from" : "Banned from (UTC)", "Until", "Rule", "Site", "Request"], list.Bans.Select(b => new[]
        {
            b.Ip, Time(b.FromUtc), b.EndedUtc is { } ended ? $"lifted {Time(ended)}" : Time(b.UntilUtc), b.Rule, b.Site, b.Evidence,
        }));
        if (list.Total > list.Bans.Count) o.WriteLine($"{N(list.Bans.Count)} of {N(list.Total)}. More with --top.");
    }

    private static int ParseTop(string text) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var top) && top is >= 1 and <= 10_000 ? top : throw new UsageException("--top must be 1 to 10000.");

    private static string N(long value) => value.ToString("N0", CultureInfo.InvariantCulture);
    private static string Time(DateTime t) => t.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
}
