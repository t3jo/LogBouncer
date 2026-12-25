using LogBouncer.Core.Net;

namespace LogBouncer.Core.Storage;

/// <summary>One ban, or a ban an observing rule would have made.</summary>
/// <param name="Enforced">False: the rule only observes, and nothing was blocked.</param>
/// <param name="Evidence">The request that caused it. Safe to show: see <see cref="Scanning.Evidence"/>.</param>
/// <param name="EndedUtc">When it ended early, or null.</param>
public sealed record BanRecord(long Id, IpKey Ip, bool Enforced, string Rule, string Group, DateTime FromUtc, DateTime UntilUtc, int Step,
    string Site, string Evidence, DateTime? EndedUtc = null, EndReason EndReason = EndReason.None);

public enum EndReason
{
    None = 0,
    Unban = 1,

    /// <summary>The address was put on the never-ban list, or turned out to be the server's own.</summary>
    NeverBan = 2,

    /// <summary>Remove-AllBans.ps1.</summary>
    Emergency = 3,

    /// <summary>A ban by hand took its place.</summary>
    Replaced = 4,
}

/// <summary>Why a rule's trigger didn't lead to a ban.</summary>
public enum Skip
{
    /// <summary>On the never-ban list.</summary>
    NeverBan = 1,
    OwnAddress = 2,
    ActiveAdmin = 3,

    /// <summary>The request was more than an hour old when it was read.</summary>
    TooOld = 4,
    Paused = 5,
    Brake = 6,

    /// <summary>An observing rule: the IP would have been banned already at that time. Nothing was stopped; this only shows
    /// what the rule finds by itself.</summary>
    AlreadyObserved = 7,
}

/// <summary>An IP that reached a rule's limit while the rule only observed.</summary>
public sealed record ObservedRecord(IpKey Ip, DateTime FirstUtc, DateTime LastUtc, long Count, string Site, string Evidence);

/// <summary>Triggers that didn't lead to a ban: one row per IP, rule, reason and hour.</summary>
public sealed record SkipRecord(IpKey Ip, string Rule, Skip Reason, DateTime FirstUtc, DateTime LastUtc, long Count, string Site, string Evidence);
