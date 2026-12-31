using System.Globalization;
using LogBouncer.Core.Detection;
using LogBouncer.Core.Following;
using LogBouncer.Core.Net;
using Microsoft.Data.Sqlite;

namespace LogBouncer.Core.Storage;

/// <summary>
/// The service's database: bans, skipped triggers, how far the logs were read, and a few settings of its own. Used by one
/// thread. Times are stored as UTC ticks.
/// </summary>
public sealed class Store : IDisposable
{
    private const int Version = 1;

    private readonly SqliteConnection _connection;
    private SqliteTransaction? _transaction;

    public Store(string path)
    {
        // Without pooling the file is released on Dispose.
        _connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        try
        {
            _connection.Open();
            Execute("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;");
            var version = Convert.ToInt32(Scalar("PRAGMA user_version"), CultureInfo.InvariantCulture);
            if (version > Version) throw new InvalidDataException($"The database was written by a newer version of LogBouncer (format {version}, this one knows {Version}).");
            if (version == 0) Create();
        }
        catch
        {
            _connection.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        _transaction?.Dispose();
        _connection.Dispose();
    }

    /// <summary>Everything written by <paramref name="work"/> is saved together, or not at all.</summary>
    public void InTransaction(Action work)
    {
        if (_transaction is not null) { work(); return; }
        _transaction = _connection.BeginTransaction();
        try
        {
            work();
            _transaction.Commit();
        }
        finally
        {
            _transaction.Dispose(); // rolls back when it wasn't committed
            _transaction = null;
        }
    }

    private void Create() => InTransaction(() => Execute($"""
        CREATE TABLE state (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE checkpoints (
            path TEXT PRIMARY KEY COLLATE NOCASE, site TEXT NOT NULL,
            at_offset INTEGER NOT NULL, at_fields TEXT, at_date TEXT,
            warm_offset INTEGER NOT NULL, warm_fields TEXT, warm_date TEXT,
            head_hash TEXT NOT NULL, head_length INTEGER NOT NULL, last_event INTEGER) WITHOUT ROWID;
        CREATE TABLE bans (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, enforced INTEGER NOT NULL, rule TEXT NOT NULL, rule_group TEXT NOT NULL,
            from_utc INTEGER NOT NULL, until_utc INTEGER NOT NULL, step INTEGER NOT NULL, site TEXT NOT NULL, evidence TEXT NOT NULL,
            ended_utc INTEGER, end_reason INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX bans_ip ON bans (ip, enforced, id);
        CREATE INDEX bans_until ON bans (enforced, until_utc);
        CREATE INDEX bans_from ON bans (enforced, from_utc);
        CREATE TABLE skips (
            ip TEXT NOT NULL, rule TEXT NOT NULL, reason INTEGER NOT NULL, hour INTEGER NOT NULL,
            first_utc INTEGER NOT NULL, last_utc INTEGER NOT NULL, count INTEGER NOT NULL, site TEXT NOT NULL, evidence TEXT NOT NULL,
            PRIMARY KEY (hour, ip, rule, reason)) WITHOUT ROWID;
        PRAGMA user_version = {Version};
        """));

    // --- state

    public string? GetState(string key) => (string?)Scalar("SELECT value FROM state WHERE key = $key", ("$key", key));

    /// <summary>Null removes the key.</summary>
    public void SetState(string key, string? value)
    {
        if (value is null) Execute("DELETE FROM state WHERE key = $key", ("$key", key));
        else Execute("INSERT INTO state (key, value) VALUES ($key, $value) ON CONFLICT (key) DO UPDATE SET value = $value", ("$key", key), ("$value", value));
    }

    public DateTime? GetTime(string key) =>
        long.TryParse(GetState(key), NumberStyles.None, CultureInfo.InvariantCulture, out var ticks) ? Time(ticks) : null;

    public void SetTime(string key, DateTime? value) => SetState(key, value?.Ticks.ToString(CultureInfo.InvariantCulture));

    // --- checkpoints

    public IReadOnlyList<Checkpoint> Checkpoints() => Query("""
        SELECT path, site, at_offset, at_fields, at_date, warm_offset, warm_fields, warm_date, head_hash, head_length, last_event FROM checkpoints
        """, r => new Checkpoint(r.GetString(0), r.GetString(1), Mark(r, 2), Mark(r, 5), r.GetString(8), r.GetInt32(9), r.IsDBNull(10) ? null : Time(r.GetInt64(10))));

    public void Save(CheckpointChanges changes)
    {
        foreach (var path in changes.Delete) Execute("DELETE FROM checkpoints WHERE path = $path", ("$path", path));
        foreach (var c in changes.Save)
            Execute("""
                INSERT OR REPLACE INTO checkpoints
                    (path, site, at_offset, at_fields, at_date, warm_offset, warm_fields, warm_date, head_hash, head_length, last_event)
                VALUES ($path, $site, $at, $atFields, $atDate, $warm, $warmFields, $warmDate, $hash, $length, $last)
                """,
                ("$path", c.Path), ("$site", c.Site), ("$at", c.At.Offset), ("$atFields", c.At.FieldsLine), ("$atDate", DateText(c.At.HeaderDate)),
                ("$warm", c.Warm.Offset), ("$warmFields", c.Warm.FieldsLine), ("$warmDate", DateText(c.Warm.HeaderDate)),
                ("$hash", c.HeadHash), ("$length", c.HeadLength), ("$last", c.LastEventUtc?.Ticks));
    }

    // Kept as state, so older versions can still open the database.
    private const string EventsKey = "events:";

    public IReadOnlyList<EventCheckpoint> EventCheckpoints() =>
        [.. Query("SELECT key, value FROM state WHERE key LIKE 'events:%'", r => (Key: r.GetString(0), Value: r.GetString(1))).Select(row =>
        {
            var n = row.Value.Split(' ').Select(v => long.Parse(v, NumberStyles.None, CultureInfo.InvariantCulture)).ToArray();
            return new EventCheckpoint(row.Key[EventsKey.Length..], new EventMark(n[0], Time(n[1])), new EventMark(n[2], Time(n[3])), n[4] == 0 ? null : Time(n[4]));
        })];

    public void Save(IEnumerable<EventCheckpoint> changes)
    {
        foreach (var c in changes)
            SetState(EventsKey + c.Source, string.Create(CultureInfo.InvariantCulture, $"{c.At.Record} {c.At.TimeUtc.Ticks} {c.Warm.Record} {c.Warm.TimeUtc.Ticks} {c.LastEventUtc?.Ticks ?? 0}"));
    }

    // --- limits of rules with a long window, as state for the same reason

    private const string LimitsKey = "limit:";

    public IReadOnlyList<LimitMark> Limits() =>
        [.. Query("SELECT key, value FROM state WHERE key LIKE 'limit:%'", r => (Key: r.GetString(0), Value: r.GetString(1))).Select(row =>
        {
            var parts = row.Key[LimitsKey.Length..].Split(':', 3); // an IPv6 address has colons of its own
            return new LimitMark(parts[0], parts[1], Ip(parts[2]), Time(long.Parse(row.Value, NumberStyles.None, CultureInfo.InvariantCulture)));
        })];

    public void Save(LimitMark mark) => SetTime($"{LimitsKey}{mark.Rule}:{mark.Fingerprint}:{mark.Ip}", mark.TimeUtc);

    public void DeleteLimitsBefore(DateTime timeUtc) =>
        Execute("DELETE FROM state WHERE key LIKE 'limit:%' AND CAST(value AS INTEGER) < $time", ("$time", timeUtc.Ticks));

    // --- bans

    /// <summary>Stores a ban and returns it with its id.</summary>
    public BanRecord Add(BanRecord ban)
    {
        var id = (long)Scalar("""
            INSERT INTO bans (ip, enforced, rule, rule_group, from_utc, until_utc, step, site, evidence)
            VALUES ($ip, $enforced, $rule, $group, $from, $until, $step, $site, $evidence) RETURNING id
            """,
            ("$ip", ban.Ip.ToString()), ("$enforced", ban.Enforced), ("$rule", ban.Rule), ("$group", ban.Group), ("$from", ban.FromUtc.Ticks),
            ("$until", ban.UntilUtc.Ticks), ("$step", ban.Step), ("$site", ban.Site), ("$evidence", ban.Evidence))!;
        return ban with { Id = id };
    }

    /// <summary>Ends an IP's bans early, observed ones included unless they aren't wanted. Returns how many were still running.</summary>
    public int End(IpKey ip, DateTime nowUtc, EndReason reason, bool onlyEnforced = false) =>
        Execute("UPDATE bans SET ended_utc = $now, end_reason = $reason WHERE ip = $ip AND ended_utc IS NULL AND until_utc > $now AND enforced >= $enforced",
            ("$enforced", onlyEnforced), ("$ip", ip.ToString()), ("$now", nowUtc.Ticks), ("$reason", (int)reason));

    /// <summary>The last real ban of each IP that still counts for the ladder. A ban that was lifted doesn't.</summary>
    public IReadOnlyList<BanRecord> LastBans(DateTime nowUtc) => Bans(
        "id IN (SELECT MAX(id) FROM bans WHERE enforced = 1 GROUP BY ip) AND ended_utc IS NULL AND until_utc > $since", 0,
        ("$since", (nowUtc - BanLadder.Memory).Ticks));

    /// <summary>The same for observed bans, where each event log has a ladder of its own and all IIS sites have one.</summary>
    public IReadOnlyList<BanRecord> LastObserved(DateTime nowUtc) => Bans(
        "id IN (SELECT MAX(id) FROM bans WHERE enforced = 0 GROUP BY ip, CASE WHEN site LIKE 'event:%' THEN site ELSE '' END) AND ended_utc IS NULL AND until_utc > $since", 0,
        ("$since", (nowUtc - BanLadder.Memory).Ticks));

    /// <summary>Bans running now, the newest first.</summary>
    public IReadOnlyList<BanRecord> ActiveBans(bool enforced, DateTime nowUtc, int limit = 0) =>
        Bans("enforced = $enforced AND ended_utc IS NULL AND until_utc > $now", limit, ("$enforced", enforced), ("$now", nowUtc.Ticks));

    /// <summary>Bans that began since then, the newest first.</summary>
    public IReadOnlyList<BanRecord> BansSince(bool enforced, DateTime sinceUtc, int limit = 0) =>
        Bans("enforced = $enforced AND from_utc >= $since", limit, ("$enforced", enforced), ("$since", sinceUtc.Ticks));

    public long CountActive(bool enforced, DateTime nowUtc) =>
        (long)Scalar("SELECT COUNT(*) FROM bans WHERE enforced = $enforced AND ended_utc IS NULL AND until_utc > $now", ("$enforced", enforced), ("$now", nowUtc.Ticks))!;

    public long CountSince(bool enforced, DateTime sinceUtc) =>
        (long)Scalar("SELECT COUNT(*) FROM bans WHERE enforced = $enforced AND from_utc >= $since", ("$enforced", enforced), ("$since", sinceUtc.Ticks))!;

    /// <summary>When IPs were unbanned: their older requests must not count any more.</summary>
    public IReadOnlyList<(IpKey Ip, DateTime TimeUtc)> UnbannedSince(DateTime sinceUtc) => Query("""
        SELECT ip, MAX(ended_utc) FROM bans WHERE ended_utc >= $since AND end_reason <> $replaced GROUP BY ip
        """, r => (Ip(r.GetString(0)), Time(r.GetInt64(1))), ("$since", sinceUtc.Ticks), ("$replaced", (int)EndReason.Replaced));

    /// <summary>Everyone who reached a rule's limit while it only observed, the most frequent first.</summary>
    public IReadOnlyList<ObservedRecord> Observed(string rule, DateTime sinceUtc) => Query("""
        SELECT ip, MIN(first), MAX(last), SUM(n), site, evidence FROM (
            SELECT ip, from_utc AS first, from_utc AS last, 1 AS n, site, evidence FROM bans WHERE enforced = 0 AND rule = $rule AND from_utc >= $since
            UNION ALL
            SELECT ip, first_utc, last_utc, count, site, evidence FROM skips WHERE rule = $rule AND first_utc >= $since AND reason IN ($never, $own, $observed))
        GROUP BY ip ORDER BY SUM(n) DESC, MAX(last) DESC
        """, r => new ObservedRecord(Ip(r.GetString(0)), Time(r.GetInt64(1)), Time(r.GetInt64(2)), r.GetInt64(3), r.GetString(4), r.GetString(5)),
        ("$rule", rule), ("$since", sinceUtc.Ticks), ("$never", (int)Skip.NeverBan), ("$own", (int)Skip.OwnAddress), ("$observed", (int)Skip.AlreadyObserved));

    private IReadOnlyList<BanRecord> Bans(string where, int limit, params (string, object?)[] values) => Query(
        $"""
        SELECT id, ip, enforced, rule, rule_group, from_utc, until_utc, step, site, evidence, ended_utc, end_reason FROM bans
        WHERE {where} ORDER BY from_utc DESC, id DESC {(limit > 0 ? "LIMIT " + limit.ToString(CultureInfo.InvariantCulture) : "")}
        """,
        r => new BanRecord(r.GetInt64(0), Ip(r.GetString(1)), r.GetBoolean(2), r.GetString(3), r.GetString(4), Time(r.GetInt64(5)), Time(r.GetInt64(6)),
            r.GetInt32(7), r.GetString(8), r.GetString(9), r.IsDBNull(10) ? null : Time(r.GetInt64(10)), (EndReason)r.GetInt32(11)), values);

    // --- skipped triggers

    public void AddSkip(IpKey ip, string rule, Skip reason, DateTime timeUtc, string site, string evidence) => Execute("""
        INSERT INTO skips (ip, rule, reason, hour, first_utc, last_utc, count, site, evidence)
        VALUES ($ip, $rule, $reason, $hour, $time, $time, 1, $site, $evidence)
        ON CONFLICT (hour, ip, rule, reason) DO UPDATE SET last_utc = MAX(last_utc, $time), count = count + 1
        """,
        ("$ip", ip.ToString()), ("$rule", rule), ("$reason", (int)reason), ("$hour", timeUtc.Ticks / TimeSpan.TicksPerHour), ("$time", timeUtc.Ticks),
        ("$site", site), ("$evidence", evidence));

    /// <summary>What safeguards stopped, per IP, rule and reason, the latest first.</summary>
    public IReadOnlyList<SkipRecord> SkipsSince(DateTime sinceUtc, int limit) => Query("""
        SELECT ip, rule, reason, MIN(first_utc), MAX(last_utc), SUM(count), site, evidence FROM skips
        WHERE hour >= $hour AND reason <> $observed GROUP BY ip, rule, reason ORDER BY MAX(last_utc) DESC LIMIT $limit
        """, r => new SkipRecord(Ip(r.GetString(0)), r.GetString(1), (Skip)r.GetInt32(2), Time(r.GetInt64(3)), Time(r.GetInt64(4)), r.GetInt64(5), r.GetString(6), r.GetString(7)),
        ("$hour", sinceUtc.Ticks / TimeSpan.TicksPerHour), ("$observed", (int)Skip.AlreadyObserved), ("$limit", limit));

    // --- housekeeping

    /// <summary>Removes evidence older than <paramref name="evidence"/>, and bans that no longer count for the ladder.</summary>
    public void Clean(DateTime nowUtc, TimeSpan evidence) => InTransaction(() =>
    {
        Execute("DELETE FROM skips WHERE hour < $hour", ("$hour", (nowUtc - evidence).Ticks / TimeSpan.TicksPerHour));
        Execute("UPDATE bans SET evidence = '' WHERE from_utc < $old AND evidence <> ''", ("$old", (nowUtc - evidence).Ticks));
        Execute("DELETE FROM bans WHERE until_utc < $old AND from_utc < $evidence", ("$old", (nowUtc - BanLadder.Memory).Ticks), ("$evidence", (nowUtc - evidence).Ticks));
    });

    private static DateTime Time(long ticks) => new(ticks, DateTimeKind.Utc);
    private static string? DateText(DateOnly? date) => date?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    private static FileMark Mark(SqliteDataReader r, int column) => new(r.GetInt64(column), r.IsDBNull(column + 1) ? null : r.GetString(column + 1),
        r.IsDBNull(column + 2) ? null : DateOnly.ParseExact(r.GetString(column + 2), "yyyy-MM-dd", CultureInfo.InvariantCulture));

    private static IpKey Ip(string text) => IpKey.TryParse(text, out var ip) ? ip : throw new InvalidDataException("The database holds an address that can't be read.");

    private SqliteCommand Command(string sql, (string Name, object? Value)[] values)
    {
        var command = _connection.CreateCommand();
        command.Transaction = _transaction;
        command.CommandText = sql;
        foreach (var (name, value) in values) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return command;
    }

    private int Execute(string sql, params (string, object?)[] values)
    {
        using var command = Command(sql, values);
        return command.ExecuteNonQuery();
    }

    private object? Scalar(string sql, params (string, object?)[] values)
    {
        using var command = Command(sql, values);
        return command.ExecuteScalar();
    }

    private List<T> Query<T>(string sql, Func<SqliteDataReader, T> read, params (string, object?)[] values)
    {
        using var command = Command(sql, values);
        using var reader = command.ExecuteReader();
        var rows = new List<T>();
        while (reader.Read()) rows.Add(read(reader));
        return rows;
    }
}
