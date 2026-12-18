namespace GameshowPro.Mdns.Internal;

internal sealed class MdnsRegistration : IAsyncDisposable
{
    internal MdnsRegistration(MdnsPublication publication, MdnsScope scope, ILogger logger)
        => (Publication, Scope, Logger) = (publication, scope, logger);
    internal MdnsPublication Publication { get; }
    internal MdnsScope Scope { get; }
    internal ILogger Logger { get; }
    internal ImmutableArray<DnsRecord> Records { get; set; } = [];
    internal bool Active { get; set; }
    internal bool EverActive { get; set; }
    internal bool Disposed { get; set; }
    internal bool Conflict { get; set; }
    internal DateTimeOffset? LastConflict { get; set; }
    internal bool Recovering { get; set; }
    internal int SendFailures { get; set; }
    internal CancellationTokenSource Stop { get; } = new();
    internal Dictionary<string, ImmutableArray<DnsRecord>> Advertised { get; } = new(StringComparer.Ordinal);
    public string? Failure { get; internal set; }
    private volatile string? _interfaceProblem;
    internal string? InterfaceProblem
    {
        get => _interfaceProblem;
        set => _interfaceProblem = value;
    }
    public ValueTask DisposeAsync() => MdnsRuntime.RemoveAsync(this);
}

internal sealed class MdnsBrowseSubscription : IAsyncDisposable
{
    internal MdnsBrowseSubscription(IEnumerable<string> names, Action<MdnsPacket> callback, ILogger logger)
        => (Names, Callback, Logger) = (names.Select(DnsNames.Canonical).ToImmutableArray(), callback, logger);
    internal ImmutableArray<string> Names { get; }
    internal Action<MdnsPacket> Callback { get; }
    internal ILogger Logger { get; }
    internal bool Disposed { get; set; }
    internal Dictionary<string, DateTimeOffset> Followups { get; } = new(StringComparer.OrdinalIgnoreCase);
    public string? Failure { get; internal set; }
    public ValueTask DisposeAsync() => MdnsRuntime.RemoveAsync(this);
}

/// <summary>One process owner for mDNS sockets, publications, queries, and responses.</summary>
internal static class MdnsRuntime
{
    private static readonly object s_gate = new();
    // These mutable collections are owned by the shared transport and accessed under s_gate.
    private static readonly List<MdnsRegistration> s_registrations = [];
    private static readonly List<MdnsBrowseSubscription> s_browsers = [];
    private static readonly Dictionary<string, MdnsChannel> s_channels = new(StringComparer.Ordinal);
    private static readonly SemaphoreSlim s_lifecycle = new(1, 1);
    private static readonly HashSet<Task> s_backgroundTasks = [];
    private static readonly List<Transmission> s_transmissions = [];
    private static IReadOnlyList<MdnsAddress>? s_testAddresses;
    private static Action<MdnsAddress, byte[], IPEndPoint?>? s_testSend;
    private static Func<DateTimeOffset> s_now = () => DateTimeOffset.UtcNow;
    private static Func<TimeSpan, Task> s_delay = delay => Task.Delay(delay);
    private static readonly TimeSpan s_transmissionLifetime = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_conflictCooldown = TimeSpan.FromSeconds(10);
    private sealed record Transmission(byte[] Source, byte[] Datagram, DateTimeOffset Sent);
    private static Receiver? s_receive4, s_receive6;
    private static long s_receiverGeneration;
    private static MdnsAddress[] s_available = [];
    private static Action<Socket, MdnsAddress, SocketOptionName>? s_testMembership;
    private static Action<MdnsAddress>? s_testBind;
    private static readonly MdnsIncidentLog s_incidents = new(() => s_now());

    private sealed class Receiver(Socket socket, long generation, MdnsMemberships memberships)
    {
        internal Socket Socket { get; } = socket;
        internal long Generation { get; } = generation;
        internal MdnsMemberships Memberships { get; } = memberships;
        internal DateTimeOffset NextRebuild { get; set; }
        internal int RebuildFailures { get; set; }
        internal MdnsAddress? RebuildTarget { get; set; }
        internal bool ReceiveProblem { get; set; }
    }
    private static CancellationTokenSource? s_stop;
    private static Task? s_maintenance;
    private static long s_generation;
    private static long s_runtimeGeneration;
    private static readonly Action<ILogger, Exception?> s_logBrowseCallbackFailure =
        LoggerMessage.Define(LogLevel.Warning, new EventId(4, nameof(s_logBrowseCallbackFailure)),
            "mDNS browse callback failed");
    public static async Task<MdnsRegistration> RegisterAsync(MdnsPublication publication, MdnsScope scope,
        ILogger logger, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(publication);
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(logger);
        cancellationToken.ThrowIfCancellationRequested();
        // Validate DNS names and TXT lengths before the object enters shared state.
        ImmutableArray<DnsRecord> validation = MdnsEngine.CreateRecords(publication, [IPAddress.Loopback]);
        _ = DnsCodec.Write(new DnsMessage { Flags = 0x8400, Answers = validation });
        MdnsRegistration registration = new(publication, scope, logger);
        await s_lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (s_gate)
            {
                s_registrations.Add(registration);
                ReconcileLocked();
                if (registration.Failure is null && HasLocalConflict(registration))
                {
                    registration.Failure = "The selected mDNS service or host name is already owned by another local registration.";
                }
            }
        }
        catch
        {
            lock (s_gate)
            {
                _ = s_registrations.Remove(registration);
            }

            await ReconcileOrShutdown().ConfigureAwait(false);
            throw;
        }
        finally { _ = s_lifecycle.Release(); }
        if (registration.Failure is not null)
        {
            return registration;
        }

        try
        {
            // Probe unique names before exposing the registration to the responder.
            for (int i = 0; i < 3; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Probe(registration);
                await s_delay(TimeSpan.FromMilliseconds(250)).WaitAsync(cancellationToken).ConfigureAwait(false);
                if (registration.Failure is not null)
                {
                    return registration;
                }
            }
            lock (s_gate)
            {
                if (registration.Disposed || registration.Failure is not null)
                {
                    return registration;
                }

                registration.Active = registration.EverActive = true;
            }
            Announce(registration);
            // The caller token only governs startup; registration disposal guards the later announcement.
            Track(Task.Run(async () =>
            {
                try
                {
                    await s_delay(TimeSpan.FromSeconds(1)).WaitAsync(registration.Stop.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (registration.Disposed) { return; }
                if (!registration.Disposed && registration.Failure is null)
                {
                    Announce(registration);
                }
            }, CancellationToken.None));
        }
        catch (OperationCanceledException)
        {
            await registration.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        return registration;
    }

    public static async Task<MdnsBrowseSubscription> BrowseAsync(IEnumerable<string> fullyQualifiedServiceNames,
        Action<MdnsPacket> onPacket, ILogger logger, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(fullyQualifiedServiceNames);
        ArgumentNullException.ThrowIfNull(onPacket);
        cancellationToken.ThrowIfCancellationRequested();
        MdnsBrowseSubscription browser = new(fullyQualifiedServiceNames, onPacket, logger);
        await s_lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (s_gate)
            {
                s_browsers.Add(browser);
                ReconcileLocked();
                if (s_channels.Count == 0)
                {
                    browser.Failure = "No eligible mDNS network interface is available.";
                }
            }
        }
        finally { _ = s_lifecycle.Release(); }
        if (browser.Failure is null)
        {
            Query(browser);
        }

        return browser;
    }

    internal static async ValueTask RemoveAsync(MdnsRegistration registration)
    {
        await s_lifecycle.WaitAsync().ConfigureAwait(false);
        try
        {
            List<(MdnsChannel Channel, ImmutableArray<DnsRecord> Records)> goodbyes;
            lock (s_gate)
            {
                if (registration.Disposed)
                {
                    return;
                }

                registration.Disposed = true;
                registration.Stop.Cancel();
                _ = s_registrations.Remove(registration);
                s_generation++;
                goodbyes = [.. s_channels.Values.Where(c => ScopeIncludesChannel(registration.Scope, c))
                    .Select(channel => (channel, MdnsEngine.Goodbye(
                        RecordsForInterface(registration, channel),
                        s_registrations.Where(r => r.Active && ScopeIncludesChannel(r.Scope, channel))
                            .SelectMany(r => RecordsForInterface(r, channel)))))];
            }
            if (registration.Active)
            {
                foreach ((MdnsChannel channel, ImmutableArray<DnsRecord> records) in goodbyes)
                {
                    if (!records.IsEmpty)
                    {
                        SendMessage(channel, new DnsMessage { Flags = 0x8400, Answers = records }, null);
                    }
                }
            }

            await ReconcileOrShutdown().ConfigureAwait(false);
        }
        finally { _ = s_lifecycle.Release(); }
    }

    internal static async ValueTask RemoveAsync(MdnsBrowseSubscription browser)
    {
        await s_lifecycle.WaitAsync().ConfigureAwait(false);
        try
        {
            lock (s_gate)
            {
                browser.Disposed = true;
                _ = s_browsers.Remove(browser);
            }
            await ReconcileOrShutdown().ConfigureAwait(false);
        }
        finally { _ = s_lifecycle.Release(); }
    }

    private static async Task ReconcileOrShutdown()
    {
        Task[] tasks;
        CancellationTokenSource? stop;
        lock (s_gate)
        {
            if (s_registrations.Count != 0 || s_browsers.Count != 0)
            {
                ReconcileLocked();
                return;
            }
            s_runtimeGeneration++;
            s_generation++;
            stop = s_stop;
            stop?.Cancel();
            foreach (MdnsChannel channel in s_channels.Values)
            {
                channel.Dispose();
            }

            s_channels.Clear();
            s_transmissions.Clear();
            s_receive4?.Socket.Dispose(); s_receive6?.Socket.Dispose();
            s_available = [];
            s_incidents.Clear();
            s_receive4 = s_receive6 = null;
            s_stop = null;
            tasks = [.. s_backgroundTasks];
        }
        try { await Task.WhenAll(tasks).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        finally { stop?.Dispose(); }
    }

    private static void Track(Task task)
    {
        lock (s_gate)
        {
            _ = s_backgroundTasks.Add(task);
        }

        _ = task.ContinueWith(completed =>
        {
            lock (s_gate)
            {
                _ = s_backgroundTasks.Remove(completed);
            }
        }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    private static void EnsureReceiversLocked()
    {
        if (s_stop is not null)
        {
            return;
        }

        long generation = ++s_runtimeGeneration;
        s_stop = new CancellationTokenSource();
        if (s_testAddresses is not null) { return; }
        s_maintenance = Maintenance(generation, s_stop.Token);
        Track(s_maintenance);
    }

    private static Receiver OpenReceiver(AddressFamily family)
    {
        Socket socket = new(family, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (s_testMembership is null)
            {
                socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                SocketOptionLevel level = family == AddressFamily.InterNetwork ? SocketOptionLevel.IP : SocketOptionLevel.IPv6;
                socket.SetSocketOption(level, SocketOptionName.PacketInformation, true);
                socket.SetSocketOption(level, SocketOptionName.MulticastLoopback, true);
                if (family == AddressFamily.InterNetworkV6)
                {
                    socket.DualMode = false;
                }

                socket.Bind(new IPEndPoint(family == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 5353));
            }

            // Windows accepts the interface index in the IPv4 membership's interface
            // field. Other platforms keep using the portable IPv4 address form.
            bool indexBased = family == AddressFamily.InterNetworkV6 || OperatingSystem.IsWindows();
            return new(socket, ++s_receiverGeneration, new(indexBased, (endpoint, operation) =>
            {
                if (s_testMembership is { } test) { test(socket, endpoint, operation); }
                else { MdnsMemberships.SetSocketMembership(socket, endpoint, operation, indexBased); }
            }));
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static void StartReceiver(Receiver receiver)
    {
        if (s_testAddresses is null)
        {
            Track(ReceiveLoop(receiver.Socket, s_runtimeGeneration, s_stop!.Token));
        }
    }

    private static Receiver? ReconcileReceiver(Receiver? receiver, AddressFamily family, MdnsAddress[] desired)
    {
        if (receiver is null)
        {
            if (desired.Length == 0) { return null; }
            try { receiver = OpenReceiver(family); }
            catch (Exception exception) when (MdnsMemberships.IsSocketOperationException(exception))
            {
                foreach (MdnsAddress endpoint in desired.DistinctBy(address => address.InterfaceIndex))
                {
                    ReportSocketOperation(endpoint, null, "receiver bind", 0, 0, exception);
                }
                return null;
            }

            foreach (MdnsAddress endpoint in desired.DistinctBy(address => address.InterfaceIndex))
            {
                ReportSocketOperation(endpoint, null, "receiver bind", receiver.Generation, 0, null);
            }
            StartReceiver(receiver);
        }

        long generation = receiver.Generation;
        MdnsAddress? unresolved = receiver.Memberships.Reconcile(desired, (endpoint, other, operation, count, error) =>
            ReportSocketOperation(endpoint, other, operation, generation, count, error));
        if (desired.Length == 0 && receiver.Memberships.NeedsCompaction)
        {
            receiver.Socket.Dispose();
            return null;
        }
        if (unresolved is null && !receiver.Memberships.NeedsCompaction)
        {
            if (receiver.RebuildTarget is { } target && receiver.Memberships.IsJoined(target))
            {
                ReportSocketOperation(target, null, "rebuild", generation, 0, null, "membership cleanup and join");
                receiver.RebuildTarget = null;
                receiver.RebuildFailures = 0;
                receiver.NextRebuild = default;
            }
            return receiver;
        }
        if (s_now() < receiver.NextRebuild) { return receiver; }

        MdnsAddress rebuildTarget = unresolved ?? desired[0];
        Receiver? candidate = null;
        try
        {
            candidate = OpenReceiver(family);
            Exception? error = null;
            _ = candidate.Memberships.Reconcile(desired, (endpoint, _, operation, _, exception) =>
            {
                // Do not interrupt a healthy adapter or commit a replacement that did
                // not fix the uncertain membership. Other isolated join failures remain retryable.
                if (operation == "join" && exception is not null &&
                    (endpoint.InterfaceIndex == rebuildTarget.InterfaceIndex || receiver.Memberships.IsJoined(endpoint)))
                {
                    error ??= exception;
                }
            });
            if (error is not null) { throw error; }
        }
        catch (Exception exception) when (MdnsMemberships.IsSocketOperationException(exception))
        {
            candidate?.Socket.Dispose();
            receiver.RebuildTarget = rebuildTarget;
            receiver.RebuildFailures = Math.Min(7, receiver.RebuildFailures + 1);
            receiver.NextRebuild = s_now().AddSeconds(10 * (1 << receiver.RebuildFailures));
            ReportSocketOperation(rebuildTarget, null, "rebuild", generation, 0, exception);
            return receiver;
        }

        receiver.Socket.Dispose();
        StartReceiver(candidate);
        foreach (MdnsAddress endpoint in desired.Where(candidate.Memberships.IsJoined).DistinctBy(x => x.InterfaceIndex))
        {
            ReportSocketOperation(endpoint, null, "join", candidate.Generation, 0, null, "receiver replacement");
            ReportSocketOperation(endpoint, null, "leave", candidate.Generation, 0, null, "receiver replacement");
            ReportSocketOperation(endpoint, null, "rebuild", candidate.Generation, 0, null, "receiver replacement");
            ReportSocketOperation(endpoint, null, "receive", candidate.Generation, 0, null, "receiver replacement");
        }
        return candidate;
    }

    private static void ReportSocketOperation(MdnsAddress endpoint, MdnsAddress? other, string operation,
        long generation, int references, Exception? exception, string? recovery = null)
    {
        MdnsRegistration[] registrations = [.. s_registrations.Where(r => Select(s_available, r.Scope)
            .Any(address => string.Equals(address.InterfaceId, endpoint.InterfaceId, StringComparison.OrdinalIgnoreCase) &&
                address.Address.AddressFamily == endpoint.Address.AddressFamily))];
        ILogger? logger = registrations.FirstOrDefault()?.Logger ?? s_browsers.FirstOrDefault()?.Logger ??
            s_registrations.FirstOrDefault()?.Logger;
        if (logger is null) { return; }
        bool leaving = operation == "leave";
        MdnsIncidentContext context = new(endpoint.InterfaceId, endpoint.Address.AddressFamily, operation,
            endpoint.InterfaceIndex, leaving ? endpoint.Address : other?.Address,
            leaving ? other?.Address : endpoint.Address, endpoint.Group, generation, references,
            registrations.Length == 0 && s_browsers.Count == 0 ? null :
                $"{registrations.Length} registration(s), {s_browsers.Count} browser(s)");
        if (exception is null) { s_incidents.Recovered(logger, context, recovery ?? operation); }
        else { s_incidents.Failure(logger, context, exception); }
    }

    private static void ReconcileLocked()
    {
        // The process owns the transport for its lifetime. Keeping the receivers alive
        // avoids racing a closing socket against a registration created immediately after disposal.
        if (s_registrations.Count == 0 && s_browsers.Count == 0)
        {
            return;
        }

        EnsureReceiversLocked();
        MdnsAddress[] available = s_available = [.. EnumerateAddresses()];
        Dictionary<MdnsRegistration, Dictionary<string, ImmutableArray<DnsRecord>>> next = [];
        foreach (MdnsRegistration registration in s_registrations)
        {
            MdnsAddress[] selected = [.. Select(available, registration.Scope)];
            next[registration] = selected.GroupBy(x => x.InterfaceId, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(group => group.Key, group => MdnsEngine.CreateRecords(registration.Publication,
                    [.. group.Select(x => x.Address)]), StringComparer.OrdinalIgnoreCase);
            if (selected.Length == 0)
            {
                registration.InterfaceProblem = null;
                registration.Failure = "Selected mDNS interface or address is unavailable.";
                registration.Records = [];
                registration.Active = false;
            }
            else if (!registration.Conflict)
            {
                if (!registration.Recovering || registration.Active) { registration.Failure = null; }
                registration.Records = MdnsEngine.CreateRecords(registration.Publication,
                    selected.Select(x => x.Address).ToArray());
                if (registration.EverActive && !registration.Active && !registration.Recovering)
                {
                    registration.Recovering = true;
                    Track(Task.Run(() => Recover(registration)));
                }
            }
        }
        MdnsAddress[] desired = [.. s_registrations.SelectMany(r => Select(available, r.Scope))
            .Concat(s_browsers.Count > 0 ? available : [])
            .DistinctBy(x => x.Key)];
        foreach (MdnsRegistration registration in s_registrations.Where(r => r.Advertised.Count > 0 && !r.Disposed))
        {
            foreach ((string interfaceId, ImmutableArray<DnsRecord> oldRecords) in registration.Advertised)
            {
                ImmutableArray<DnsRecord> replacement = next[registration].GetValueOrDefault(interfaceId, []);
                ImmutableArray<DnsRecord> retained = [.. s_registrations.Where(r => r != registration && r.Active && !r.Disposed)
                    .SelectMany(r => next[r].GetValueOrDefault(interfaceId, [])), .. replacement];
                ImmutableArray<DnsRecord> goodbye = MdnsEngine.Goodbye(oldRecords, retained);
                if (!goodbye.IsEmpty)
                {
                    foreach (MdnsChannel channel in s_channels.Values.Where(c =>
                                 string.Equals(c.Address.InterfaceId, interfaceId, StringComparison.OrdinalIgnoreCase) &&
                                 desired.Any(address => address.Key == c.Address.Key)))
                    {
                        SendMessage(channel, new DnsMessage { Flags = 0x8400, Answers = goodbye }, null);
                    }
                }
            }
        }
        bool useMembership = s_testAddresses is null || s_testMembership is not null;
        Receiver? previous4 = s_receive4;
        Receiver? previous6 = s_receive6;
        if (useMembership)
        {
            s_receive4 = ReconcileReceiver(s_receive4, AddressFamily.InterNetwork,
                [.. desired.Where(x => x.Address.AddressFamily == AddressFamily.InterNetwork)]);
            s_receive6 = ReconcileReceiver(s_receive6, AddressFamily.InterNetworkV6,
                [.. desired.Where(x => x.Address.AddressFamily == AddressFamily.InterNetworkV6)]);
        }

        HashSet<string> eligible = [.. desired.Where(endpoint => !useMembership ||
            GetReceiver(endpoint)?.Memberships.IsJoined(endpoint) == true).Select(endpoint => endpoint.Key)];
        foreach (string old in s_channels.Keys.Where(key => !eligible.Contains(key)).ToArray())
        {
            s_channels[old].Dispose();
            _ = s_channels.Remove(old);
        }
        foreach (MdnsRegistration registration in s_registrations.Where(r => !r.Active))
        {
            registration.Advertised.Clear();
        }

        HashSet<string> renewed = [];
        foreach (MdnsAddress endpoint in desired)
        {
            if (!eligible.Contains(endpoint.Key)) { continue; }
            Receiver? receiver = GetReceiver(endpoint);
            if (s_channels.ContainsKey(endpoint.Key))
            {
                if (!ReferenceEquals(receiver, endpoint.Address.AddressFamily == AddressFamily.InterNetwork
                    ? previous4 : previous6))
                {
                    _ = renewed.Add(endpoint.Key);
                }
                continue;
            }

            try
            {
                s_testBind?.Invoke(endpoint);
                MdnsChannel channel = s_testSend is null
                    ? new(endpoint, (socket, token) => ReceiveLoop(socket, s_runtimeGeneration, token), s_stop!.Token)
                    : new(endpoint, s_testSend);
                s_channels.Add(endpoint.Key, channel);
                _ = renewed.Add(endpoint.Key);
                Track(channel.ReceiveTask);
                ReportSocketOperation(endpoint, null, "bind", receiver?.Generation ?? 0, 0, null);
            }
            catch (Exception exception) when (MdnsMemberships.IsSocketOperationException(exception))
            {
                ReportSocketOperation(endpoint, null, "bind", receiver?.Generation ?? 0, 0, exception);
            }
        }
        foreach (MdnsRegistration registration in s_registrations)
        {
            UpdateInterfaceProblem(registration);
            MdnsAddress[] usable = [.. Select(s_available, registration.Scope)
                .Where(address => s_channels.ContainsKey(address.Key))];
            next[registration] = usable.GroupBy(x => x.InterfaceId, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(group => group.Key, group => MdnsEngine.CreateRecords(registration.Publication,
                    [.. group.Select(x => x.Address)]), StringComparer.OrdinalIgnoreCase);
            if (!registration.Conflict && registration.Failure is null &&
                usable.Length == 0)
            {
                registration.Failure = "No usable mDNS socket is available for the selected scope.";
            }
        }
        s_incidents.RetireExcept(
            desired.Select(endpoint => (endpoint.InterfaceId, endpoint.Address.AddressFamily)).ToHashSet(),
            desired.Select(endpoint => (endpoint.InterfaceId, endpoint.Address.AddressFamily, endpoint.Address)).ToHashSet());
        foreach (MdnsRegistration registration in s_registrations.Where(r => r.Active && !r.Disposed))
        {
            if (!HasLocalConflict(registration, true)) { continue; }
            registration.Active = false;
            registration.Failure = "The selected mDNS service or host name is already owned by another local registration.";
            foreach ((string interfaceId, ImmutableArray<DnsRecord> oldRecords) in registration.Advertised)
            {
                ImmutableArray<DnsRecord> retained = [.. s_registrations.Where(r => r != registration && r.Active)
                    .SelectMany(r => next[r].GetValueOrDefault(interfaceId, []))];
                ImmutableArray<DnsRecord> goodbye = MdnsEngine.Goodbye(oldRecords, retained);
                foreach (MdnsChannel channel in s_channels.Values.Where(c =>
                             string.Equals(c.Address.InterfaceId, interfaceId, StringComparison.OrdinalIgnoreCase)))
                {
                    if (!goodbye.IsEmpty)
                    {
                        SendMessage(channel, new DnsMessage { Flags = 0x8400, Answers = goodbye }, null);
                    }
                }
            }
            registration.Advertised.Clear();
            if (!registration.Recovering)
            {
                registration.Recovering = true;
                Track(Task.Run(() => Recover(registration)));
            }
        }
        foreach (MdnsRegistration registration in s_registrations.Where(r => r.Active && !r.Disposed))
        {
            foreach ((string interfaceId, ImmutableArray<DnsRecord> records) in next[registration])
            {
                bool changed = !registration.Advertised.TryGetValue(interfaceId, out ImmutableArray<DnsRecord> old) ||
                    !SameRecords(old, records);
                foreach (MdnsChannel channel in s_channels.Values.Where(c =>
                    string.Equals(c.Address.InterfaceId, interfaceId, StringComparison.OrdinalIgnoreCase) &&
                    ScopeIncludesChannel(registration.Scope, c) &&
                    (changed || renewed.Contains(c.Address.Key) || c.SendProblem is not null)))
                {
                    SendMessage(channel, new DnsMessage { Flags = 0x8400, Answers = records }, null);
                }
            }
            registration.Advertised.Clear();
            foreach ((string interfaceId, ImmutableArray<DnsRecord> records) in next[registration])
            {
                registration.Advertised[interfaceId] = records;
            }
        }

        foreach (MdnsRegistration registration in s_registrations.Where(r => r.Active && r.Failure is null))
        {
            if (!s_channels.Values.Any(channel => channel.SendProblem is null && ScopeIncludesChannel(registration.Scope, channel)))
            {
                registration.Failure = "No usable mDNS socket is available for the selected scope.";
            }
        }

        foreach (MdnsBrowseSubscription browser in s_browsers)
        {
            browser.Failure = s_channels.Count == 0 ? "No eligible mDNS network interface is available." : null;
        }
    }

    private static Receiver? GetReceiver(MdnsAddress endpoint) =>
        endpoint.Address.AddressFamily == AddressFamily.InterNetwork ? s_receive4 : s_receive6;

    private static void UpdateInterfaceProblem(MdnsRegistration registration)
    {
        string[] unavailable = [.. Select(s_available, registration.Scope)
            .Where(endpoint => !s_channels.TryGetValue(endpoint.Key, out MdnsChannel? channel) ||
                channel.SendProblem is not null || channel.ReceiveProblem || GetReceiver(endpoint)?.ReceiveProblem == true)
            .Select(endpoint => endpoint.Address.ToString())];
        registration.InterfaceProblem = unavailable.Length == 0 ? null :
            $"mDNS socket unavailable on {string.Join(", ", unavailable)}.";
    }

    private static List<MdnsAddress> EnumerateAddresses()
    {
        if (s_testAddresses is not null) { return [.. s_testAddresses]; }
        List<MdnsAddress> result = [];
        foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up)
            {
                continue;
            }

            IPInterfaceProperties properties;
            try { properties = nic.GetIPProperties(); } catch { continue; }
            foreach (UnicastIPAddressInformation entry in properties.UnicastAddresses)
            {
                IPAddress address = entry.Address;
                if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6) ||
                    address.IsIPv6LinkLocal && address.ScopeId == 0)
                {
                    continue;
                }

                int? index;
                try
                {
                    index = address.AddressFamily == AddressFamily.InterNetwork
                        ? properties.GetIPv4Properties()?.Index : properties.GetIPv6Properties()?.Index;
                }
                catch (NetworkInformationException) { continue; }
                if (index is > 0)
                {
                    result.Add(new(nic.Id, index.Value, address));
                }
            }
        }
        // Keep loopback available for an explicitly selected scope and for machines
        // whose only usable network is loopback.
        return result;
    }

    internal static IDisposable InstallTestTransport(IReadOnlyList<MdnsAddress> addresses,
        Action<MdnsAddress, byte[], IPEndPoint?> send, Func<DateTimeOffset> now, Func<TimeSpan, Task> delay,
        Action<Socket, MdnsAddress, SocketOptionName>? membership = null, Action<MdnsAddress>? bind = null)
    {
        lock (s_gate)
        {
            if (s_registrations.Count != 0 || s_browsers.Count != 0 || s_channels.Count != 0)
            {
                throw new InvalidOperationException("The mDNS runtime must be idle before installing test transport.");
            }
            s_testAddresses = addresses;
            s_testSend = send;
            s_testMembership = membership;
            s_testBind = bind;
            s_now = now;
            s_delay = delay;
            return new TestTransportLease();
        }
    }

    private sealed class TestTransportLease : IDisposable
    {
        public void Dispose()
        {
            lock (s_gate)
            {
                if (s_registrations.Count != 0 || s_browsers.Count != 0)
                {
                    throw new InvalidOperationException("Dispose test registrations before removing test transport.");
                }
                s_testAddresses = null;
                s_testSend = null;
                s_testMembership = null;
                s_testBind = null;
                s_now = () => DateTimeOffset.UtcNow;
                s_delay = delay => Task.Delay(delay);
                s_transmissions.Clear();
            }
        }
    }

    internal static void ReconcileForTest()
    {
        lock (s_gate) { ReconcileLocked(); }
    }

    internal static void DispatchForTest(byte[] datagram, int interfaceIndex, IPAddress destination,
        IPEndPoint source)
    {
        if (DnsCodec.TryRead(datagram, out DnsMessage? message))
        {
            Dispatch(message!, datagram, interfaceIndex, destination, source);
        }
    }

    internal static IEnumerable<MdnsAddress> Select(IEnumerable<MdnsAddress> available, MdnsScope scope)
    {
        MdnsAddress[] all = [.. available];
        IEnumerable<MdnsAddress> candidates = scope.NetworkInterfaceId is null && scope.LocalAddress is null &&
            scope.LocalAddresses is null &&
            all.Any(x => !IPAddress.IsLoopback(x.Address))
            ? all.Where(x => !IPAddress.IsLoopback(x.Address)) : all.AsEnumerable();
        return candidates.Where(x => (scope.NetworkInterfaceId is null ||
                string.Equals(scope.NetworkInterfaceId, x.InterfaceId, StringComparison.OrdinalIgnoreCase)) &&
            (scope.LocalAddress is null || scope.LocalAddress.Equals(x.Address)) &&
            (scope.LocalAddresses is null || scope.LocalAddresses.Any(address => AddressEquals(address, x.Address))));
    }

    private static bool AddressEquals(IPAddress left, IPAddress right) =>
        left.AddressFamily == right.AddressFamily && left.GetAddressBytes().AsSpan().SequenceEqual(right.GetAddressBytes()) &&
        (!left.IsIPv6LinkLocal || left.ScopeId == right.ScopeId);

    private static bool SameRecords(ImmutableArray<DnsRecord> left, ImmutableArray<DnsRecord> right) =>
        left.Length == right.Length && left.All(record => right.Any(other => DnsRecords.Equivalent(record, other)));

    private static bool HasLocalConflict(MdnsRegistration registration, bool addressChangeOnly = false)
    {
        MdnsAddress[] available = [.. s_channels.Values.Select(channel => channel.Address)];
        IEnumerable<MdnsRegistration> others = addressChangeOnly
            ? s_registrations.TakeWhile(other => other != registration) : s_registrations;
        foreach (MdnsRegistration other in others.Where(other => other != registration &&
                     other.Active && !other.Disposed))
        {
            foreach (IGrouping<string, MdnsAddress> selected in Select(available, registration.Scope)
                         .GroupBy(address => address.InterfaceId, StringComparer.OrdinalIgnoreCase))
            {
                MdnsAddress[] theirs = [.. Select(available, other.Scope).Where(address =>
                    string.Equals(address.InterfaceId, selected.Key, StringComparison.OrdinalIgnoreCase))];
                if (theirs.Length == 0)
                {
                    continue;
                }

                bool explicitSet = registration.Scope.LocalAddresses is not null ||
                    other.Scope.LocalAddresses is not null;
                if (addressChangeOnly && !explicitSet || !explicitSet &&
                    !selected.Any(ours => theirs.Any(theirsAddress => ours.Key == theirsAddress.Key)))
                {
                    continue;
                }

                ImmutableArray<DnsRecord> ours = MdnsEngine.CreateRecords(registration.Publication,
                    [.. selected.Select(address => address.Address)]);
                ImmutableArray<DnsRecord> otherRecords = MdnsEngine.CreateRecords(other.Publication,
                    [.. theirs.Select(address => address.Address)]);
                bool legacyConflict = MdnsEngine.HasConflict(new DnsMessage { Answers = ours }, otherRecords);
                if (legacyConflict)
                {
                    return true;
                }

                if (explicitSet)
                {
                    string ourHost = ((SrvData)ours.First(record => record.Type == DnsTypes.Srv).Data).Target;
                    string theirHost = ((SrvData)otherRecords.First(record => record.Type == DnsTypes.Srv).Data).Target;
                    if (DnsNames.Equals(ourHost, theirHost) &&
                        !SameAddressSet(ours, otherRecords))
                    {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static bool SameAddressSet(ImmutableArray<DnsRecord> left, ImmutableArray<DnsRecord> right)
    {
        DnsRecord[] addresses = [.. left.Where(record => record.Type is DnsTypes.A or DnsTypes.Aaaa)];
        DnsRecord[] otherAddresses = [.. right.Where(record => record.Type is DnsTypes.A or DnsTypes.Aaaa)];
        return addresses.Length == otherAddresses.Length &&
            addresses.All(record => otherAddresses.Any(other => DnsRecords.Equivalent(record, other)));
    }

    private static async Task Recover(MdnsRegistration registration)
    {
        try
        {
            while (!registration.Disposed)
            {
                DateTimeOffset? last;
                lock (s_gate) { last = registration.LastConflict; }
                if (last is not null)
                {
                    TimeSpan wait = last.Value + s_conflictCooldown - s_now();
                    if (wait > TimeSpan.Zero)
                    {
                        await s_delay(wait).WaitAsync(registration.Stop.Token).ConfigureAwait(false);
                    }
                }
                bool retry;
                lock (s_gate)
                {
                    if (registration.Disposed) { return; }
                    retry = registration.LastConflict != last || HasLocalConflict(registration) ||
                        !s_channels.Values.Any(channel => ScopeIncludesChannel(registration.Scope, channel));
                    if (!retry)
                    {
                        registration.Conflict = false;
                    }
                }
                if (retry)
                {
                    await s_delay(TimeSpan.FromSeconds(1)).WaitAsync(registration.Stop.Token).ConfigureAwait(false);
                    continue;
                }
                string? previousFailure = registration.Failure;
                int previousSendFailures = registration.SendFailures;
                for (int i = 0; i < 3; i++)
                {
                    Probe(registration);
                    await s_delay(TimeSpan.FromMilliseconds(250)).WaitAsync(registration.Stop.Token).ConfigureAwait(false);
                    if (registration.Disposed || registration.Conflict || registration.SendFailures != previousSendFailures ||
                        registration.Failure != previousFailure) { break; }
                }
                lock (s_gate)
                {
                    if (registration.Disposed) { return; }
                    if (registration.Conflict || registration.SendFailures != previousSendFailures ||
                        registration.Failure != previousFailure || HasLocalConflict(registration) ||
                        !s_channels.Values.Any(channel => ScopeIncludesChannel(registration.Scope, channel)))
                    {
                        continue;
                    }
                    registration.Active = true;
                    registration.EverActive = true;
                    registration.Failure = null;
                }
                Announce(registration);
                return;
            }
        }
        catch (OperationCanceledException) when (registration.Disposed) { }
        catch (Exception ex) { registration.Failure = ex.Message; }
        finally { registration.Recovering = false; }
    }

    private static async Task Maintenance(long generation, CancellationToken cancellationToken)
    {
        using PeriodicTimer timer = new(TimeSpan.FromSeconds(10));
        try
        {
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
            {
                MdnsBrowseSubscription[] browsers;
                lock (s_gate)
                {
                    if (generation != s_runtimeGeneration)
                    {
                        break;
                    }

                    ReconcileLocked();
                    browsers = [.. s_browsers];
                }
                foreach (MdnsBrowseSubscription browser in browsers)
                {
                    Query(browser);
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    private static async Task ReceiveLoop(Socket socket, long generation, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[9000];
        bool hadFailure = false;
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                AddressFamily family = socket.AddressFamily;
                SocketReceiveMessageFromResult received = await socket.ReceiveMessageFromAsync(buffer, SocketFlags.None,
                    new IPEndPoint(family == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0),
                    cancellationToken).ConfigureAwait(false);
                if (hadFailure)
                {
                    ReportReceiveOperation(socket, null);
                    hadFailure = false;
                }

                if (received.RemoteEndPoint is not IPEndPoint source ||
                    !DnsCodec.TryRead(buffer.AsSpan(0, received.ReceivedBytes), out DnsMessage? decoded))
                {
                    continue;
                }

                if (generation == Volatile.Read(ref s_runtimeGeneration))
                {
                    Dispatch(decoded!, buffer.AsSpan(0, received.ReceivedBytes), received.PacketInformation.Interface,
                        received.PacketInformation.Address, source, socket);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) when (cancellationToken.IsCancellationRequested) { break; }
            catch (Exception) when (cancellationToken.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                hadFailure = true;
                ReportReceiveOperation(socket, ex);
                try { await Task.Delay(100, cancellationToken).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }
    }

    private static bool IsCurrentReceiveSocket(Socket socket) =>
        ReferenceEquals(s_receive4?.Socket, socket) || ReferenceEquals(s_receive6?.Socket, socket) ||
        s_channels.Values.Any(channel => channel.UsesSocket(socket));

    private static void ReportReceiveOperation(Socket socket, Exception? exception)
    {
        lock (s_gate)
        {
            if (!IsCurrentReceiveSocket(socket)) { return; }
            Receiver? receiver = socket.AddressFamily == AddressFamily.InterNetwork ? s_receive4 : s_receive6;
            if (ReferenceEquals(receiver?.Socket, socket))
            {
                receiver.ReceiveProblem = exception is not null;
                foreach (MdnsAddress endpoint in s_channels.Values.Select(channel => channel.Address)
                    .Where(endpoint => endpoint.Address.AddressFamily == socket.AddressFamily)
                    .DistinctBy(endpoint => endpoint.InterfaceIndex))
                {
                    ReportSocketOperation(endpoint, null, "receive", receiver.Generation, 0, exception);
                }
            }
            else
            {
                MdnsChannel channel = s_channels.Values.First(c => c.UsesSocket(socket));
                channel.ReceiveProblem = exception is not null;
                ReportSocketOperation(channel.Address, null, "sender receive", receiver?.Generation ?? 0, 0, exception);
            }

            foreach (MdnsRegistration registration in s_registrations)
            {
                UpdateInterfaceProblem(registration);
            }
        }
    }

    private static void Dispatch(DnsMessage message, ReadOnlySpan<byte> datagram, int interfaceIndex,
        IPAddress destination, IPEndPoint source, Socket? socket = null)
    {
        if ((message.Flags & 0x780f) != 0 || message.IsResponse && source.Port != 5353)
        {
            return;
        }

        MdnsChannel[] channels;
        MdnsBrowseSubscription[] browsers;
        lock (s_gate)
        {
            if (socket is not null && !IsCurrentReceiveSocket(socket)) { return; }
            List<MdnsAddress> available = EnumerateAddresses();
            bool ownPacket = IsOwnPacket(source, datagram, available.Select(address => address.Address), s_now());
            channels = [.. s_channels.Values.Where(c => c.Address.InterfaceIndex == interfaceIndex &&
                (destination.Equals(c.Address.Address) || IsGroupDestination(destination, c.Group)))];
            if (channels.Length == 0)
            {
                return;
            }

            browsers = [.. s_browsers.Where(b => !b.Disposed)];
            if (!ownPacket && (message.IsResponse || source.Port == 5353 && !message.Authorities.IsEmpty))
            {
                DnsMessage conflictMessage = FilterCurrentOwnedAddresses(message, source, available);
                foreach (MdnsRegistration registration in s_registrations.Where(r => !r.Disposed &&
                             (r.Failure is null || r.Conflict || r.Recovering)))
                {
                    if ((!registration.Active || message.IsResponse) &&
                        channels.Any(channel => ScopeIncludesChannel(registration.Scope, channel) &&
                        MdnsEngine.HasConflict(conflictMessage, RecordsForInterface(registration, channel))))
                    {
                        DateTimeOffset now = s_now();
                        if (registration.Conflict)
                        {
                            registration.LastConflict = now;
                        }
                        else if (registration.Active &&
                            (registration.LastConflict is null || now - registration.LastConflict > TimeSpan.FromSeconds(10)))
                        {
                            registration.LastConflict = now;
                            Announce(registration);
                        }
                        else
                        {
                            registration.Conflict = true;
                            registration.Active = false;
                            registration.LastConflict = now;
                            registration.Failure = "Another mDNS responder owns this service or host name.";
                            if (registration.EverActive && !registration.Recovering)
                            {
                                registration.Recovering = true;
                                Track(Task.Run(() => Recover(registration)));
                            }
                        }
                    }
                }
            }
        }
        if (message.IsResponse)
        {
            MdnsPacket packet = new(message, interfaceIndex, destination, source.Address);
            foreach (MdnsBrowseSubscription browser in browsers)
            {
                lock (s_gate)
                {
                    if (browser.Disposed || socket is not null && !IsCurrentReceiveSocket(socket)) { continue; }
                }
                try { browser.Callback(packet); }
                catch (Exception ex) { s_logBrowseCallbackFailure(browser.Logger, ex); }
                QueryFollowups(browser, channels[0], message);
            }
            return;
        }
        if (message.Questions.IsEmpty)
        {
            return;
        }

        foreach (MdnsChannel channel in channels)
        {
            if (source.Port != 5353) { Respond(channel, message, source, socket); continue; }
            ImmutableArray<DnsQuestion> multicast = [.. message.Questions.Where(q => (q.Class & 0x8000) == 0)];
            ImmutableArray<DnsQuestion> unicast = [.. message.Questions.Where(q => (q.Class & 0x8000) != 0)];
            if (!multicast.IsEmpty)
            {
                Respond(channel, message with { Questions = multicast }, source, socket);
            }

            if (!unicast.IsEmpty)
            {
                Respond(channel, message with { Questions = unicast }, source, socket);
            }
        }
    }

    private static DnsMessage FilterCurrentOwnedAddresses(DnsMessage message, IPEndPoint source,
        IReadOnlyCollection<MdnsAddress> available)
    {
        if (source.Port != 5353 || !available.Any(address => SameSourceBytes(address.Address, source.Address)))
        {
            return message;
        }

        // A delayed or repacked multicast echo can outlive the exact-datagram history.
        // Only address records still selected and backed by a live channel are ours.
        List<DnsRecord> owned = [];
        foreach (MdnsRegistration registration in s_registrations.Where(r => !r.Disposed &&
                     (r.Active || r.Recovering && !HasLocalConflict(r) ||
                      !r.EverActive && r.Failure is null)))
        {
            foreach (IGrouping<string, MdnsAddress> selected in Select(available, registration.Scope)
                         .Where(address => s_channels.ContainsKey(address.Key))
                         .GroupBy(address => address.InterfaceId, StringComparer.OrdinalIgnoreCase))
            {
                owned.AddRange(MdnsEngine.CreateRecords(registration.Publication,
                    [.. selected.Select(address => address.Address)]).Where(record =>
                    record.Type is DnsTypes.A or DnsTypes.Aaaa));
            }
        }

        bool IsCurrentOwnedAddress(DnsRecord record) =>
            record.Type is DnsTypes.A or DnsTypes.Aaaa && record.Data is AddressData &&
            owned.Any(candidate => DnsRecords.Equivalent(candidate, record));

        return message with
        {
            Answers = [.. message.Answers.Where(record => !IsCurrentOwnedAddress(record))],
            Authorities = [.. message.Authorities.Where(record => !IsCurrentOwnedAddress(record))],
            Additionals = [.. message.Additionals.Where(record => !IsCurrentOwnedAddress(record))]
        };
    }

    private static void Respond(MdnsChannel channel, DnsMessage message, IPEndPoint source, Socket? socket)
    {
        MdnsRegistration[] registrations;
        DnsRecord[] owned;
        long generation;
        lock (s_gate)
        {
            if (!IsCurrentChannel(channel) || socket is not null && !IsCurrentReceiveSocket(socket)) { return; }
            generation = s_generation;
            registrations = [.. s_registrations.Where(r => r.Active && !r.Disposed && r.Failure is null &&
                ScopeIncludesChannel(r.Scope, channel))];
            owned = [.. registrations.SelectMany(registration => RecordsForInterface(registration, channel))];
        }

        ImmutableArray<DnsRecord> records = MdnsEngine.Query(message, owned, source.Port == 5353);
        if (records.IsEmpty)
        {
            return;
        }

        bool legacy = source.Port != 5353;
        bool unicast = legacy || message.Questions.Any(q => (q.Class & 0x8000) != 0);
        DnsMessage response = new()
        {
            Id = legacy ? message.Id : (ushort)0,
            Flags = 0x8400,
            Questions = legacy ? message.Questions : [],
            Answers = legacy ? [.. records.Select(r => r with
                { Ttl = Math.Min(r.Ttl, 10u), Class = r.BaseClass })] : records
        };
        bool truncated = (message.Flags & 0x0200) != 0;
        if (unicast && !truncated)
        {
            lock (s_gate)
            {
                if (s_generation == generation && (socket is null || IsCurrentReceiveSocket(socket)) &&
                        registrations.All(r => r.Active && !r.Disposed))
                {
                    SendMessage(channel, response, source);
                }
            }
        }
        else
        {
            Track(Task.Run(async () =>
            {
                await Task.Delay(truncated ? Random.Shared.Next(400, 501) : Random.Shared.Next(20, 120))
                    .ConfigureAwait(false);
                lock (s_gate)
                {
                    if (s_generation == generation && (socket is null || IsCurrentReceiveSocket(socket)) &&
                        registrations.All(r => r.Active && !r.Disposed))
                    {
                        SendMessage(channel, response, unicast ? source : null);
                    }
                }
            }));
        }
    }

    private static bool IsGroupDestination(IPAddress destination, IPAddress group) =>
        destination.AddressFamily == group.AddressFamily &&
        destination.GetAddressBytes().AsSpan().SequenceEqual(group.GetAddressBytes());

    private static void Probe(MdnsRegistration registration)
    {
        lock (s_gate)
        {
            foreach (MdnsChannel channel in ChannelsFor(registration.Scope))
            {
                ImmutableArray<DnsRecord> owned = RecordsForInterface(registration, channel);
                ImmutableArray<DnsQuestion> questions = [.. owned.Where(r => r.CacheFlush)
                    .Select(r => new DnsQuestion(r.Name, DnsTypes.Any)).DistinctBy(q => q.Name)];
                SendMessage(channel, new DnsMessage
                {
                    Questions = questions,
                    Authorities = [.. owned.Where(r => r.CacheFlush)]
                }, null);
            }
        }
    }

    private static void Announce(MdnsRegistration registration)
    {
        lock (s_gate)
        {
            if (registration.Disposed || !registration.Active || registration.Failure is not null)
            {
                return;
            }

            foreach (MdnsChannel channel in ChannelsFor(registration.Scope))
            {
                ImmutableArray<DnsRecord> records = RecordsForInterface(registration, channel);
                SendMessage(channel, new DnsMessage
                {
                    Flags = 0x8400,
                    Answers = records
                }, null);
                if (registration.Failure is null) { registration.Advertised[channel.Address.InterfaceId] = records; }
            }
        }
    }

    private static void Query(MdnsBrowseSubscription browser)
    {
        if (browser.Disposed)
        {
            return;
        }

        ImmutableArray<DnsQuestion> questions = [.. browser.Names.Select(n => new DnsQuestion(n, DnsTypes.Ptr))];
        MdnsChannel[] channels;
        lock (s_gate)
        {
            channels = [.. s_channels.Values];
        }

        foreach (MdnsChannel channel in channels)
        {
            SendMessage(channel, new DnsMessage { Questions = questions }, null);
        }
    }

    private static void QueryFollowups(MdnsBrowseSubscription browser, MdnsChannel channel, DnsMessage response)
    {
        ImmutableArray<DnsQuestion>.Builder questions = ImmutableArray.CreateBuilder<DnsQuestion>();
        foreach (DnsRecord record in response.Answers.Concat(response.Additionals))
        {
            if (record.Ttl == 0)
            {
                continue;
            }

            if (record.Type == DnsTypes.Ptr && record.Data is NameData instance &&
                browser.Names.Any(n => DnsNames.Equals(n, record.Name)))
            {
                questions.Add(new(instance.Name, DnsTypes.Srv));
                questions.Add(new(instance.Name, DnsTypes.Txt));
            }
            else if (record.Type == DnsTypes.Srv && record.Data is SrvData srv &&
                browser.Names.Any(n => IsInstanceOf(record.Name, n)))
            {
                questions.Add(new(srv.Target, DnsTypes.A));
                questions.Add(new(srv.Target, DnsTypes.Aaaa));
            }
        }
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (DnsQuestion question in questions.DistinctBy(q => (q.Name, q.Type)))
        {
            string key = $"{channel.Address.Key}|{question.Name}|{question.Type}";
            bool shouldSend;
            lock (s_gate)
            {
                shouldSend = !browser.Disposed &&
                    (!browser.Followups.TryGetValue(key, out DateTimeOffset last) || now - last > TimeSpan.FromSeconds(5));
                if (shouldSend)
                {
                    if (browser.Followups.Count >= 256)
                    {
                        _ = browser.Followups.Remove(browser.Followups.MinBy(p => p.Value).Key);
                    }

                    browser.Followups[key] = now;
                }
            }
            if (shouldSend)
            {
                SendMessage(channel, new DnsMessage { Questions = [question] }, null);
            }
        }
    }

    private static bool IsInstanceOf(string instanceName, string serviceName)
    {
        IReadOnlyList<string> instance = DnsNames.Labels(instanceName);
        IReadOnlyList<string> service = DnsNames.Labels(serviceName);
        return instance.Count == service.Count + 1 &&
            instance.Skip(1).Zip(service).All(pair =>
                string.Equals(pair.First, pair.Second, StringComparison.OrdinalIgnoreCase));
    }

    private static MdnsChannel[] ChannelsFor(MdnsScope scope)
    {
        lock (s_gate)
        {
            return [.. s_channels.Values.Where(x => ScopeIncludesChannel(scope, x))];
        }
    }

    private static bool ScopeIncludesChannel(MdnsScope scope, MdnsChannel channel)
        => Select(s_available, scope).Any(x => x.Key == channel.Address.Key);

    private static ImmutableArray<DnsRecord> RecordsForInterface(MdnsRegistration registration,
        MdnsChannel channel)
    {
        // Cache-flush address records form one RRset per host on an interface.
        IPAddress[] addresses = [.. Select(s_available, registration.Scope)
            .Where(x => s_channels.ContainsKey(x.Key) && string.Equals(x.InterfaceId, channel.Address.InterfaceId,
                StringComparison.OrdinalIgnoreCase))
            .Select(x => x.Address)];
        return MdnsEngine.CreateRecords(registration.Publication, addresses);
    }

    private static void SendMessage(MdnsChannel channel, DnsMessage message, IPEndPoint? destination)
    {
        // Keep datagrams under the conventional Ethernet mDNS payload. The codec writes
        // uncompressed names, so large catalogues are split into several responses.
        ImmutableArray<DnsRecord> records = message.Answers;
        if (records.Length == 0)
        {
            TrySend(channel, message, destination);
            return;
        }
        ImmutableArray<DnsRecord>.Builder batch = ImmutableArray.CreateBuilder<DnsRecord>();
        foreach (DnsRecord record in records)
        {
            batch.Add(record);
            DnsMessage candidate = message with { Answers = batch.ToImmutable() };
            try
            {
                if (DnsCodec.Write(candidate).Length <= 1300)
                {
                    continue;
                }
            }
            catch (Exception ex) { ReportSendFailure(channel, ex); return; }
            batch.RemoveAt(batch.Count - 1);
            if (batch.Count > 0)
            {
                TrySend(channel, message with { Answers = batch.ToImmutable() }, destination);
            }

            batch.Clear(); batch.Add(record);
        }
        if (batch.Count > 0)
        {
            TrySend(channel, message with { Answers = batch.ToImmutable() }, destination);
        }
    }

    private static void TrySend(MdnsChannel channel, DnsMessage message, IPEndPoint? destination)
    {
        try
        {
            byte[] bytes = DnsCodec.Write(message);
            if (bytes.Length > 9000)
            {
                throw new InvalidOperationException("An mDNS record exceeds the maximum supported datagram size.");
            }

            Transmission transmission;
            lock (s_gate)
            {
                if (!IsCurrentChannel(channel)) { return; }
                transmission = RecordTransmission(channel.Address.Address, bytes, s_now());
                try
                {
                    channel.Send(bytes, destination);
                    if (!channel.HasSent || channel.SendProblem is not null)
                    {
                        channel.HasSent = true;
                        channel.SendProblem = null;
                        ReportSocketOperation(channel.Address, null, "send",
                            GetReceiver(channel.Address)?.Generation ?? 0, 0, null);
                        foreach (MdnsRegistration registration in s_registrations.Where(r =>
                            ScopeIncludesChannel(r.Scope, channel)))
                        {
                            UpdateInterfaceProblem(registration);
                        }
                    }
                }
                catch
                {
                    _ = s_transmissions.Remove(transmission);
                    throw;
                }
            }
        }
        catch (Exception ex) { ReportSendFailure(channel, ex); }
    }

    internal static bool IsOwnPacket(IPEndPoint source, ReadOnlySpan<byte> datagram,
        IEnumerable<IPAddress> localAddresses, DateTimeOffset now)
    {
        lock (s_gate)
        {
            PruneTransmissions(now);
            if (source.Port != 5353)
            {
                return false;
            }
            byte[] sourceBytes = source.Address.GetAddressBytes();
            foreach (Transmission item in s_transmissions)
            {
                if (item.Source.AsSpan().SequenceEqual(sourceBytes) && item.Datagram.AsSpan().SequenceEqual(datagram))
                {
                    return localAddresses.Any(address => SameSourceBytes(address, source.Address));
                }
            }
            return false;
        }
    }

    internal static void RememberTransmission(IPAddress source, byte[] datagram, DateTimeOffset now)
    {
        lock (s_gate) { _ = RecordTransmission(source, datagram, now); }
    }

    private static Transmission RecordTransmission(IPAddress source, byte[] datagram, DateTimeOffset now)
    {
        PruneTransmissions(now);
        // A bounded two-second window accommodates bursts from many address channels.
        if (s_transmissions.Count == 4096) { s_transmissions.RemoveAt(0); }
        Transmission transmission = new(source.GetAddressBytes(), [.. datagram], now);
        s_transmissions.Add(transmission);
        return transmission;
    }

    private static void PruneTransmissions(DateTimeOffset now) =>
        s_transmissions.RemoveAll(item => now - item.Sent > s_transmissionLifetime);

    private static bool SameSourceBytes(IPAddress left, IPAddress right) =>
        left.AddressFamily == right.AddressFamily && left.GetAddressBytes().AsSpan().SequenceEqual(right.GetAddressBytes());

    private static bool IsCurrentChannel(MdnsChannel channel) =>
        s_channels.TryGetValue(channel.Address.Key, out MdnsChannel? current) && ReferenceEquals(channel, current);

    private static void ReportSendFailure(MdnsChannel channel, Exception exception)
    {
        lock (s_gate)
        {
            if (!IsCurrentChannel(channel)) { return; }
            ReportSocketOperation(channel.Address, null, "send", GetReceiver(channel.Address)?.Generation ?? 0, 0, exception);
            channel.SendProblem = exception.Message;
            foreach (MdnsRegistration registration in s_registrations.Where(r => !r.Disposed &&
                         ScopeIncludesChannel(r.Scope, channel)))
            {
                UpdateInterfaceProblem(registration);
                if (!s_channels.Values.Any(c => c.SendProblem is null && ScopeIncludesChannel(registration.Scope, c)))
                {
                    registration.SendFailures++;
                    registration.Failure = exception.Message;
                }
            }
        }
    }
}

internal sealed record MdnsAddress(string InterfaceId, int InterfaceIndex, IPAddress Address)
{
    internal static IPAddress IPv4Group { get; } = IPAddress.Parse("224.0.0.251");
    internal static IPAddress IPv6Group { get; } = IPAddress.Parse("ff02::fb");
    internal IPAddress Group => Address.AddressFamily == AddressFamily.InterNetwork ? IPv4Group : IPv6Group;
    public string Key => $"{InterfaceId}|{InterfaceIndex}|{Address}";
}

internal sealed class MdnsChannel : IDisposable
{
    private readonly Socket? _sender;
    private readonly CancellationTokenSource? _channelStop;
    private readonly Action<MdnsAddress, byte[], IPEndPoint?>? _testSend;
    private readonly object _sendGate = new();
    private bool _disposed;
    public MdnsAddress Address { get; }
    public IPAddress Group => Address.Group;
    internal bool HasSent { get; set; }
    internal string? SendProblem { get; set; }
    internal bool ReceiveProblem { get; set; }
    public Task ReceiveTask { get; }
    public bool UsesSocket(Socket socket) => ReferenceEquals(socket, _sender);

    public MdnsChannel(MdnsAddress address, Func<Socket, CancellationToken, Task> receiveLoop, CancellationToken stop)
    {
        Address = address;
        AddressFamily family = address.Address.AddressFamily;
        _sender = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            _sender.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            _sender.SetSocketOption(family == AddressFamily.InterNetwork ? SocketOptionLevel.IP : SocketOptionLevel.IPv6,
                SocketOptionName.PacketInformation, true);
            _sender.SetSocketOption(family == AddressFamily.InterNetwork ? SocketOptionLevel.IP : SocketOptionLevel.IPv6,
                SocketOptionName.MulticastLoopback, true);
            _sender.SetSocketOption(family == AddressFamily.InterNetwork ? SocketOptionLevel.IP : SocketOptionLevel.IPv6,
                SocketOptionName.MulticastTimeToLive, 255);
            _sender.Ttl = 255;
            if (family == AddressFamily.InterNetwork)
            {
                _sender.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, address.Address.GetAddressBytes());
            }
            else
            {
                _sender.DualMode = false;
                _sender.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastInterface, address.InterfaceIndex);
            }
            _sender.Bind(new IPEndPoint(address.Address, 5353));
            _channelStop = CancellationTokenSource.CreateLinkedTokenSource(stop);
            ReceiveTask = receiveLoop(_sender, _channelStop.Token);
        }
        catch
        {
            _channelStop?.Dispose();
            _sender.Dispose();
            throw;
        }
    }

    internal MdnsChannel(MdnsAddress address, Action<MdnsAddress, byte[], IPEndPoint?> testSend)
    {
        Address = address;
        _testSend = testSend;
        ReceiveTask = Task.CompletedTask;
    }

    public void Send(byte[] bytes, IPEndPoint? destination)
    {
        lock (_sendGate)
        {
            if (_testSend is not null)
            {
                _testSend(Address, bytes, destination);
                return;
            }
            IPEndPoint target = destination ?? new IPEndPoint(
                Address.Address.AddressFamily == AddressFamily.InterNetworkV6
                    ? new IPAddress(Group.GetAddressBytes(), Address.InterfaceIndex) : Group, 5353);
            _ = _sender!.SendTo(bytes, target);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _channelStop?.Cancel();
        _sender?.Dispose();
        _channelStop?.Dispose();
    }
}
