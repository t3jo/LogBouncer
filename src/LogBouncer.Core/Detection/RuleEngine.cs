using System.Runtime.InteropServices;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;

namespace LogBouncer.Core.Detection;

/// <summary>A rule matched an event. <see cref="Triggered"/>: this event also reached the rule's limit.</summary>
public readonly record struct RuleHit(Rule Rule, bool Triggered);

/// <summary>
/// Counts matches per rule and IP in sliding time windows. Windows use the events' own times, so reading old logs gives the
/// same result as watching them live. Not thread-safe.
/// </summary>
public sealed class RuleEngine
{
    /// <summary>With a ratio, the share is taken over at most this many of the IP's latest requests.</summary>
    private const int RatioSamples = 2 * RuleLoader.MaxRatioCount;

    private readonly Rule[] _rules;
    private readonly int _maxIps;
    private readonly long _longestWindow;
    private readonly Dictionary<IpKey, IpState> _ips = [];

    public RuleEngine(IReadOnlyList<Rule> rules, int maxTrackedIps = 200_000)
    {
        _rules = [.. rules];
        _maxIps = maxTrackedIps;
        _longestWindow = rules.Count == 0 ? 0 : rules.Max(r => r.Window.Ticks);
    }

    public int TrackedIps => _ips.Count;

    /// <summary>Adds the rules that match to <paramref name="hits"/>, which is cleared first.</summary>
    public void Process(ILogEvent e, IpKey ip, List<RuleHit> hits)
    {
        hits.Clear();
        for (var i = 0; i < _rules.Length; i++)
        {
            var rule = _rules[i];
            // Before anything is counted: a ratio must not see events of another log.
            if (rule.Source != e.Source) continue;
            if (rule.Sites is not null && !rule.Sites.Contains(e.Site)) continue;
            var matched = rule.Match.IsMatch(e);
            // A ratio also needs the requests that don't match.
            if (!matched && rule.Ratio is null) continue;

            var state = StateOf(ip, e.TimeUtc.Ticks);
            var counter = state.Counters[i] ??= Counter.For(rule);
            var triggered = counter.Add(e, matched);
            if (matched) hits.Add(new RuleHit(rule, triggered));
        }
    }

    /// <summary>Forgets an IP's counts, so an unbanned IP isn't banned again for old requests.</summary>
    public void Forget(IpKey ip) => _ips.Remove(ip);

    private IpState StateOf(IpKey ip, long ticks)
    {
        ref var state = ref CollectionsMarshal.GetValueRefOrAddDefault(_ips, ip, out var exists);
        if (!exists)
        {
            var added = state = new IpState(_rules.Length) { LastSeen = ticks };
            if (_ips.Count > _maxIps) MakeRoom(ticks); // invalidates the ref
            return added;
        }
        state!.LastSeen = Math.Max(state.LastSeen, ticks);
        return state;
    }

    private void MakeRoom(long now)
    {
        foreach (var (ip, state) in _ips)
            if (state.LastSeen < now - _longestWindow) _ips.Remove(ip);
        var target = _maxIps - _maxIps / 10;
        if (_ips.Count <= target) return;
        foreach (var ip in _ips.OrderBy(p => p.Value.LastSeen).Take(_ips.Count - target).Select(p => p.Key).ToArray()) _ips.Remove(ip);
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
