using System.Runtime.InteropServices;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;

namespace LogBouncer.Core.Detection;

/// <summary>A rule matched an event. <see cref="Triggered"/>: this event also reached the rule's limit.</summary>
public readonly record struct RuleHit(Rule Rule, bool Triggered);

/// <summary>When an IP last reached the limit of a rule with a long window. Its count started again from zero then.</summary>
/// <param name="Fingerprint">Of the rule at that time. A rule that was changed counts anew.</param>
public sealed record LimitMark(string Rule, string Fingerprint, IpKey Ip, DateTime TimeUtc);

/// <summary>
/// Counts matches per rule and IP in sliding time windows. Windows use the events' own times, so reading old logs gives the
/// same result as watching them live. Not thread-safe.
/// </summary>
/// <remarks>
/// Each source has counters and a clock of its own. After a restart one log can be hours behind another, and a common clock
/// would throw away counts that the slower one still needs.
/// </remarks>
public sealed class RuleEngine
{
    /// <summary>With a ratio, the share is taken over at most this many of the IP's latest requests.</summary>
    private const int RatioSamples = 2 * RuleLoader.MaxRatioCount;

    /// <summary>Lines can come this much too late and still find the counts of their IP. IIS writes each site's log about once a minute.</summary>
    private static readonly TimeSpan Late = TimeSpan.FromMinutes(10);

    private readonly SourceCounters[] _sources;

    /// <param name="maxTrackedIps">For each source.</param>
    public RuleEngine(IReadOnlyList<Rule> rules, int maxTrackedIps = 200_000) : this(rules, maxTrackedIps, TimeSpan.FromHours(1)) { }

    /// <param name="forgetEvery">How often IPs whose time is over are dropped. Tests compare with never.</param>
    internal RuleEngine(IReadOnlyList<Rule> rules, int maxTrackedIps, TimeSpan forgetEvery) =>
        _sources = [.. rules.GroupBy(r => r.Source).Select(g => new SourceCounters(g.Key, [.. g], maxTrackedIps, forgetEvery))];

    public int TrackedIps => _sources.Sum(s => s.TrackedIps);

    /// <summary>
    /// After a restart the last window is read again, and events that already led to a limit must not count for a second one.
    /// Up to the shortest ban that can't do harm: they have left the window when the ban ends. For longer windows the limits
    /// have to be remembered: see <see cref="Resume"/>.
    /// </summary>
    public static bool MustRemember(Rule rule) => rule.Window > BanLadder.Steps[0];

    /// <summary>The limits that were reached before a restart. Replayed events up to then aren't counted again.</summary>
    public void Resume(IEnumerable<LimitMark> marks)
    {
        foreach (var mark in marks)
            foreach (var source in _sources) source.Resume(mark);
    }

    /// <summary>Adds the rules that match to <paramref name="hits"/>, which is cleared first.</summary>
    /// <param name="replay">The event was handled before a restart. It only fills the counters again.</param>
    public void Process(ILogEvent e, IpKey ip, List<RuleHit> hits, bool replay = false)
    {
        hits.Clear();
        foreach (var source in _sources)
            if (source.Name == e.Source) source.Process(e, ip, hits, replay);
    }

    /// <summary>Forgets an IP's counts, so an unbanned IP isn't banned again for old requests.</summary>
    public void Forget(IpKey ip)
    {
        foreach (var source in _sources) source.Forget(ip);
    }

    /// <summary>The rules and counts of one source.</summary>
    private sealed class SourceCounters(string name, Rule[] rules, int maxIps, TimeSpan forgetEvery)
    {
        private readonly long _longestWindow = rules.Max(r => r.Window.Ticks);
        private readonly Dictionary<IpKey, IpState> _ips = [];
        private readonly Dictionary<(IpKey, int), long> _reached = []; // before the restart
        private long _newest, _cleaned;

        public string Name => name;
        public int TrackedIps => _ips.Count;
        public void Forget(IpKey ip) => _ips.Remove(ip);

        public void Resume(LimitMark mark)
        {
            var i = Array.FindIndex(rules, r => r.Id == mark.Rule && r.Fingerprint == mark.Fingerprint);
            if (i >= 0) _reached[(mark.Ip, i)] = mark.TimeUtc.Ticks;
        }

        public void Process(ILogEvent e, IpKey ip, List<RuleHit> hits, bool replay)
        {
            var ticks = e.TimeUtc.Ticks;
            if (ticks > _newest) MoveClock(ticks);
            for (var i = 0; i < rules.Length; i++)
            {
                var rule = rules[i];
                if (rule.Sites is not null && !rule.Sites.Contains(e.Site)) continue;
                var matched = rule.Match.IsMatch(e);
                // A ratio also needs the requests that don't match.
                if (!matched && rule.Ratio is null) continue;
                if (replay && _reached.TryGetValue((ip, i), out var reached) && ticks <= reached) continue;

                var state = StateOf(ip, ticks);
                var counter = state.Counters[i] ??= Counter.For(rule);
                var triggered = counter.Add(e, matched);
                if (matched) hits.Add(new RuleHit(rule, triggered));
            }
        }

        /// <summary>Drops IPs whose requests have left every window: they can't change a result any more.</summary>
        private void MoveClock(long ticks)
        {
            if (_newest == 0) _cleaned = ticks;
            _newest = ticks;
            if (ticks - _cleaned < forgetEvery.Ticks) return;
            _cleaned = ticks;
            RemoveBefore(ticks - _longestWindow - Late.Ticks);
        }

        private void RemoveBefore(long ticks)
        {
            foreach (var (ip, state) in _ips)
                if (state.LastSeen < ticks) _ips.Remove(ip);
        }

        private IpState StateOf(IpKey ip, long ticks)
        {
            ref var state = ref CollectionsMarshal.GetValueRefOrAddDefault(_ips, ip, out var exists);
            if (!exists)
            {
                var added = state = new IpState(rules.Length) { LastSeen = ticks };
                if (_ips.Count > maxIps) MakeRoom(); // invalidates the ref
                return added;
            }
            state!.LastSeen = Math.Max(state.LastSeen, ticks);
            return state;
        }

        private void MakeRoom()
        {
            RemoveBefore(_newest - _longestWindow - Late.Ticks);
            var target = maxIps - maxIps / 10;
            if (_ips.Count <= target) return;
            foreach (var ip in _ips.OrderBy(p => p.Value.LastSeen).Take(_ips.Count - target).Select(p => p.Key).ToArray()) _ips.Remove(ip);
        }
    }

    private sealed class IpState(int rules)
    {
        public readonly Counter?[] Counters = new Counter?[rules];
        public long LastSeen;
    }

    private abstract class Counter(Rule rule)
    {
        protected readonly Rule Rule = rule;
        private long _newest;

        public static Counter For(Rule rule) =>
            rule.Distinct is not null ? new DistinctCounter(rule) : rule.Ratio is not null ? new RatioCounter(rule) : new PlainCounter(rule);

        /// <summary>True when the limit is reached. The counter then starts again from zero.</summary>
        public bool Add(ILogEvent e, bool matched)
        {
            var ticks = e.TimeUtc.Ticks;
            // Lines can be slightly out of order, so the window ends at the newest time seen.
            _newest = Math.Max(_newest, ticks);
            var oldest = _newest - Rule.Window.Ticks;
            return ticks > oldest && Add(e, matched, ticks, oldest);
        }

        protected abstract bool Add(ILogEvent e, bool matched, long ticks, long oldest);
    }

    private sealed class PlainCounter(Rule rule) : Counter(rule)
    {
        private readonly Queue<long> _times = new(); // never longer than the rule's count

        protected override bool Add(ILogEvent e, bool matched, long ticks, long oldest)
        {
            while (_times.TryPeek(out var t) && t <= oldest) _times.Dequeue();
            _times.Enqueue(ticks);
            if (_times.Count < Rule.Count) return false;
            _times.Clear();
            return true;
        }
    }

    private sealed class DistinctCounter(Rule rule) : Counter(rule)
    {
        private readonly Dictionary<int, long> _lastSeen = []; // hash of the value (seeded per process); never more than the rule's count

        protected override bool Add(ILogEvent e, bool matched, long ticks, long oldest)
        {
            _lastSeen[string.GetHashCode(e.Get(Rule.Distinct!) ?? "", StringComparison.OrdinalIgnoreCase)] = ticks;
            if (_lastSeen.Count < Rule.Count) return false;
            foreach (var (hash, t) in _lastSeen)
                if (t <= oldest) _lastSeen.Remove(hash);
            if (_lastSeen.Count < Rule.Count) return false;
            _lastSeen.Clear();
            return true;
        }
    }

    private sealed class RatioCounter(Rule rule) : Counter(rule)
    {
        private readonly Queue<(long Ticks, bool Matched)> _requests = new();
        private int _matched;

        protected override bool Add(ILogEvent e, bool matched, long ticks, long oldest)
        {
            while (_requests.TryPeek(out var r) && (r.Ticks <= oldest || _requests.Count >= RatioSamples))
            {
                _requests.Dequeue();
                if (r.Matched) _matched--;
            }
            _requests.Enqueue((ticks, matched));
            if (matched) _matched++;
            if (!matched || _matched < Rule.Count || _matched < Rule.Ratio * _requests.Count) return false;
            _requests.Clear();
            _matched = 0;
            return true;
        }
    }
}
