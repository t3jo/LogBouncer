using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;

namespace LogBouncer.Core.Detection;

/// <summary>How long a ban lasts: longer each time the same IP comes back.</summary>
public static class BanLadder
{
    public static IReadOnlyList<TimeSpan> Steps { get; } = [TimeSpan.FromHours(1), TimeSpan.FromHours(24), TimeSpan.FromDays(7), TimeSpan.FromDays(30)];

    /// <summary>An IP without a ban for this long starts from the bottom again.</summary>
    public static TimeSpan Memory { get; } = TimeSpan.FromDays(90);

    /// <summary>The step for a new ban. <paramref name="previousStep"/> is -1 for a first ban.</summary>
    public static int NextStep(int previousStep, TimeSpan startAt)
    {
        var first = 0;
        while (first < Steps.Count - 1 && Steps[first] < startAt) first++;
        return Math.Min(Math.Max(previousStep + 1, first), Steps.Count - 1);
    }
}

public sealed record Ban(IpKey Ip, Rule Rule, DateTime FromUtc, TimeSpan Length)
{
    public DateTime UntilUtc => FromUtc + Length;
}

/// <summary>Remembers each IP's last ban, to work out the next one.</summary>
public sealed class BanHistory
{
    private readonly Dictionary<IpKey, (int Step, DateTime Until)> _last = [];

    /// <summary>The ladder step for a new ban, or null when the IP was still banned at that time.</summary>
    public int? NextStep(IpKey ip, TimeSpan startAt, DateTime timeUtc)
    {
        var step = -1;
        if (_last.TryGetValue(ip, out var last))
        {
            if (timeUtc < last.Until) return null;
            if (timeUtc - last.Until < BanLadder.Memory) step = last.Step;
        }
        return BanLadder.NextStep(step, startAt);
    }

    /// <summary>The step of the IP's last ban, or -1 when it had none that still counts.</summary>
    public int LastStep(IpKey ip, DateTime timeUtc) => _last.TryGetValue(ip, out var last) && timeUtc - last.Until < BanLadder.Memory ? last.Step : -1;

    public void Add(IpKey ip, int step, DateTime untilUtc) => _last[ip] = (step, untilUtc);

    /// <summary>The next ban starts from the bottom again.</summary>
    public void Forget(IpKey ip) => _last.Remove(ip);

    public void RemoveOld(DateTime nowUtc)
    {
        foreach (var (ip, last) in _last)
            if (nowUtc - last.Until >= BanLadder.Memory) _last.Remove(ip);
    }
}

/// <summary>Works out which bans the rules would have led to. It changes nothing on the system.</summary>
public sealed class BanSimulator
{
    private readonly BanHistory _history = new();

    /// <summary>The new ban, or null when the IP would still have been banned at that time.</summary>
    public Ban? Trigger(IpKey ip, Rule rule, DateTime timeUtc)
    {
        if (_history.NextStep(ip, rule.StartAt, timeUtc) is not { } step) return null;
        var ban = new Ban(ip, rule, timeUtc, BanLadder.Steps[step]);
        _history.Add(ip, step, ban.UntilUtc);
        return ban;
    }
}
