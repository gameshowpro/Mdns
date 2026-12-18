using Microsoft.Extensions.Logging;

namespace GameshowPro.Mdns.Tests;

public sealed class MdnsIncidentLogTests
{
    private static readonly MdnsIncidentContext s_context = new("adapter-1", AddressFamily.InterNetwork, "join", 12,
        IPAddress.Parse("169.254.1.130"), IPAddress.Parse("192.0.2.106"), IPAddress.Parse("224.0.0.251"),
        ReceiverGeneration: 1, ReferenceCount: 0, AffectedScopes: "service-1, service-2, service-3");

    [Fact]
    public void RepeatedFailureOver54HoursLogsOnlyChangesAndBoundedSummaries()
    {
        DateTimeOffset started = DateTimeOffset.UnixEpoch;
        DateTimeOffset now = started;
        MdnsIncidentLog log = new(() => now);
        CaptureLogger logger = new();
        SocketException first = new((int)SocketError.InvalidArgument);
        log.Failure(logger, s_context, first);

        const int RetrySeconds = 2;
        int retries = (int)TimeSpan.FromHours(54).TotalSeconds / RetrySeconds;
        for (int attempt = 1; attempt <= retries; attempt++)
        {
            now = started.AddSeconds(attempt * RetrySeconds);
            log.Failure(logger, s_context with
            {
                ReceiverGeneration = attempt + 1,
                AffectedScopes = attempt % 2 == 0 ? s_context.AffectedScopes : "service-1"
            }, first);
        }

        Entry initial = Assert.Single(logger.Entries, entry => entry.EventId == 20);
        Assert.Same(first, initial.Exception);
        Assert.Equal(s_context.AffectedScopes, initial.State["AffectedScopes"]);
        Assert.Equal(s_context.OldAddress, initial.State["OldAddress"]);
        Assert.Equal(s_context.NewAddress, initial.State["NewAddress"]);
        Assert.Equal(s_context.Group, initial.State["Group"]);
        Assert.Equal(s_context.InterfaceIndex, initial.State["InterfaceIndex"]);
        Assert.Equal(s_context.ReceiverGeneration, initial.State["ReceiverGeneration"]);
        Assert.Equal(s_context.ReferenceCount, initial.State["ReferenceCount"]);
        Assert.Equal(first.SocketErrorCode, initial.State["SocketError"]);
        Assert.Equal(first.NativeErrorCode, initial.State["NativeError"]);

        Entry[] summaries = [.. logger.Entries.Where(entry => entry.EventId == 21)];
        Assert.Equal(216, summaries.Length);
        Assert.Equal(30L, summaries[0].State["Repeats"]);
        Assert.All(summaries.Skip(1), entry => Assert.Equal(450L, entry.State["Repeats"]));
        Assert.All(summaries, entry => Assert.Null(entry.Exception));
        Assert.Equal(96780L, summaries[^1].State["Suppressed"]);

        SocketException changed = new((int)SocketError.AddressNotAvailable);
        log.Failure(logger, s_context, changed);
        Assert.Same(changed, logger.Entries[^1].Exception);
        Assert.Equal(420L, logger.Entries[^1].State["Repeats"]);

        log.Recovered(logger, s_context, "replaced receiver");
        log.Recovered(logger, s_context, "no second recovery");
        Entry recovery = Assert.Single(logger.Entries, entry => entry.EventId == 22);
        Assert.Equal(TimeSpan.FromHours(54), recovery.State["Elapsed"]);
        Assert.Equal(retries + 2L, recovery.State["Attempts"]);
        Assert.Equal((long)retries, recovery.State["Suppressed"]);
        Assert.Equal("replaced receiver", recovery.State["Action"]);

        log.Failure(logger, s_context, first);
        Assert.Same(first, logger.Entries[^1].Exception);
        Assert.Equal(1L, logger.Entries[^1].State["Attempts"]);
    }

    [Fact]
    public void ScopeRetirementKeepsOtherAdaptersAndFamiliesIndependent()
    {
        MdnsIncidentLog log = new();
        CaptureLogger logger = new();
        SocketException exception = new((int)SocketError.InvalidArgument);
        MdnsIncidentContext otherAdapter = s_context with { InterfaceId = "adapter-2" };
        MdnsIncidentContext otherFamily = s_context with { Family = AddressFamily.InterNetworkV6 };
        log.Failure(logger, s_context, exception);
        log.Failure(logger, otherAdapter, exception);
        log.Failure(logger, otherFamily, exception);

        log.RetireExcept(new HashSet<(string, AddressFamily)>
        {
            (s_context.InterfaceId, s_context.Family),
            (otherFamily.InterfaceId, otherFamily.Family)
        });
        log.Failure(logger, s_context, exception);
        log.Failure(logger, otherAdapter, exception);
        log.Failure(logger, otherFamily, exception);
        Assert.Equal(4, logger.Entries.Count);

        log.Clear();
        log.Recovered(logger, s_context, "shutdown");
        Assert.Equal(4, logger.Entries.Count);
    }

    [Theory]
    [InlineData("bind")]
    [InlineData("send")]
    [InlineData("sender receive")]
    public void FailedSenderAddressesAreTrackedAndRetiredIndependently(string operation)
    {
        MdnsIncidentLog log = new();
        CaptureLogger logger = new();
        MdnsIncidentContext failed = s_context with { Operation = operation };
        log.Failure(logger, failed, new SocketException((int)SocketError.AddressNotAvailable));

        MdnsIncidentContext second = failed with { NewAddress = IPAddress.Parse("192.0.2.107") };
        log.Recovered(logger, second, "socket operation succeeded");
        _ = Assert.Single(logger.Entries);

        SocketException exception = new((int)SocketError.AddressNotAvailable);
        log.Failure(logger, second, exception);
        log.Failure(logger, failed, exception);
        log.Failure(logger, second, exception);
        Assert.Equal(2, logger.Entries.Count);

        log.RetireExcept(new HashSet<(string, AddressFamily)> { (failed.InterfaceId, failed.Family) },
            new HashSet<(string, AddressFamily, IPAddress)> { (second.InterfaceId, second.Family, second.NewAddress!) });
        log.Recovered(logger, failed, "obsolete socket removed");
        Assert.Equal(2, logger.Entries.Count);
        log.Recovered(logger, second, "socket operation succeeded");
        Assert.Equal(22, logger.Entries[^1].EventId);
        Assert.Equal(2L, logger.Entries[^1].State["Attempts"]);
    }

    private sealed record Entry(int EventId, Exception? Exception, IReadOnlyDictionary<string, object?> State);

    private sealed class CaptureLogger : ILogger
    {
        internal List<Entry> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            IReadOnlyList<KeyValuePair<string, object?>> fields = Assert.IsAssignableFrom<IReadOnlyList<KeyValuePair<string, object?>>>(state);
            Entries.Add(new Entry(eventId.Id, exception, fields.ToDictionary(pair => pair.Key, pair => pair.Value)));
        }
    }
}
