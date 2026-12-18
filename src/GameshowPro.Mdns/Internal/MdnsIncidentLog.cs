namespace GameshowPro.Mdns.Internal;

internal readonly record struct MdnsIncidentContext(
    string InterfaceId, AddressFamily Family, string Operation, int InterfaceIndex,
    IPAddress? OldAddress, IPAddress? NewAddress, IPAddress? Group, long ReceiverGeneration,
    int ReferenceCount, string? AffectedScopes);

internal sealed partial class MdnsIncidentLog(Func<DateTimeOffset>? clock = null)
{
    private const int MaxIncidents = 1024;
    private static readonly TimeSpan s_initialInterval = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan s_repeatInterval = TimeSpan.FromMinutes(15);
    private readonly Dictionary<IncidentKey, Incident> _incidents = [];
    private readonly object _gate = new();
    private readonly Func<DateTimeOffset> _clock = clock ?? (() => DateTimeOffset.UtcNow);

    private readonly record struct IncidentKey(string InterfaceId, AddressFamily Family, string Operation, IPAddress? Address)
    {
        internal IncidentKey(MdnsIncidentContext context)
            : this(context.InterfaceId, context.Family, context.Operation,
                context.Operation is "bind" or "send" or "sender receive" ? context.NewAddress : null) { }
    }

    private readonly record struct FailureDetails(Type ExceptionType, SocketError? SocketError, int NativeError,
        int InterfaceIndex, IPAddress? OldAddress, IPAddress? NewAddress, IPAddress? Group)
    {
        internal FailureDetails(MdnsIncidentContext context, Exception exception)
            : this(exception.GetType(), (exception as SocketException)?.SocketErrorCode,
                (exception as SocketException)?.NativeErrorCode ?? exception.HResult, context.InterfaceIndex,
                context.OldAddress, context.NewAddress, context.Group) { }
    }

    private sealed class Incident(DateTimeOffset now)
    {
        internal DateTimeOffset Started { get; } = now;
        internal DateTimeOffset LastAttempt { get; set; } = now;
        internal DateTimeOffset NextSummary { get; set; }
        internal FailureDetails Details { get; set; }
        internal long Attempts { get; set; }
        internal long Suppressed { get; set; }
        internal long Summarized { get; set; }
    }

    // Call once for the socket operation, regardless of how many registrations it affects.
    internal void Failure(ILogger logger, MdnsIncidentContext context, Exception exception)
    {
        DateTimeOffset now = _clock();
        IncidentKey key = new(context);
        FailureDetails details = new(context, exception);
        bool changed;
        long attempts;
        long suppressed;
        long repeats;
        lock (_gate)
        {
            if (!_incidents.TryGetValue(key, out Incident? incident))
            {
                if (_incidents.Count == MaxIncidents)
                {
                    _ = _incidents.Remove(_incidents.MinBy(pair => pair.Value.LastAttempt).Key);
                }
                _incidents.Add(key, incident = new Incident(now));
            }

            incident.LastAttempt = now;
            attempts = ++incident.Attempts;
            changed = attempts == 1 || details != incident.Details;
            if (changed)
            {
                incident.Details = details;
                incident.NextSummary = now + s_initialInterval;
            }
            else
            {
                ++incident.Suppressed;
                if (now < incident.NextSummary) { return; }
                incident.NextSummary = now + s_repeatInterval;
            }

            suppressed = incident.Suppressed;
            repeats = suppressed - incident.Summarized;
            incident.Summarized = suppressed;
        }

        if (changed)
        {
            LogFailure(logger, context.Operation, context.Family, context.InterfaceId, context.InterfaceIndex,
                context.OldAddress, context.NewAddress, context.Group, context.ReceiverGeneration,
                context.ReferenceCount, details.SocketError, details.NativeError, context.AffectedScopes,
                attempts, repeats, exception);
        }
        else
        {
            LogRepeats(logger, context.Operation, context.Family, context.InterfaceId, context.InterfaceIndex,
                context.ReceiverGeneration, details.SocketError, details.NativeError, attempts, repeats, suppressed);
        }
    }

    internal void Recovered(ILogger logger, MdnsIncidentContext context, string action)
    {
        Incident? incident;
        lock (_gate)
        {
            if (!_incidents.Remove(new IncidentKey(context), out incident)) { return; }
        }

        if (logger.IsEnabled(LogLevel.Information))
        {
            TimeSpan elapsed = _clock() - incident.Started;
            LogRecovery(logger, context.Operation, context.Family, context.InterfaceId, context.InterfaceIndex,
                elapsed, incident.Attempts, incident.Suppressed, action);
        }
    }

    internal void RetireExcept(IReadOnlySet<(string InterfaceId, AddressFamily Family)> active,
        IReadOnlySet<(string InterfaceId, AddressFamily Family, IPAddress Address)>? activeAddresses = null)
    {
        lock (_gate)
        {
            foreach (IncidentKey key in _incidents.Keys)
            {
                if (!active.Contains((key.InterfaceId, key.Family)) ||
                    (key.Address is not null && activeAddresses is not null &&
                    !activeAddresses.Contains((key.InterfaceId, key.Family, key.Address))))
                {
                    _ = _incidents.Remove(key);
                }
            }
        }
    }

    internal void Clear()
    {
        lock (_gate) { _incidents.Clear(); }
    }

    [LoggerMessage(EventId = 20, Level = LogLevel.Warning,
        Message = "mDNS {Operation} failed on {Family} adapter {InterfaceId} ({InterfaceIndex}): " +
        "{OldAddress} -> {NewAddress}, group {Group}, receiver {ReceiverGeneration}, {ReferenceCount} references, " +
        "socket error {SocketError}, native error {NativeError}, scopes {AffectedScopes}; " +
        "{Attempts} attempts, {Repeats} repeats since last report")]
    private static partial void LogFailure(ILogger logger, string operation, AddressFamily family,
        string interfaceId, int interfaceIndex, IPAddress? oldAddress, IPAddress? newAddress, IPAddress? group,
        long receiverGeneration, int referenceCount, SocketError? socketError, int nativeError,
        string? affectedScopes, long attempts, long repeats, Exception exception);

    [LoggerMessage(EventId = 21, Level = LogLevel.Warning,
        Message = "mDNS {Operation} still failing on {Family} adapter {InterfaceId} ({InterfaceIndex}), " +
        "receiver {ReceiverGeneration}: socket error {SocketError}, native error {NativeError}; " +
        "{Attempts} attempts, {Repeats} repeats since last report, {Suppressed} suppressed total")]
    private static partial void LogRepeats(ILogger logger, string operation, AddressFamily family, string interfaceId,
        int interfaceIndex, long receiverGeneration, SocketError? socketError, int nativeError, long attempts,
        long repeats, long suppressed);

    [LoggerMessage(EventId = 22, Level = LogLevel.Information,
        Message = "mDNS {Operation} recovered on {Family} adapter {InterfaceId} ({InterfaceIndex}) after " +
        "{Elapsed}, {Attempts} attempts, {Suppressed} suppressed: {Action}")]
    private static partial void LogRecovery(ILogger logger, string operation, AddressFamily family, string interfaceId,
        int interfaceIndex, TimeSpan elapsed, long attempts, long suppressed, string action);
}
