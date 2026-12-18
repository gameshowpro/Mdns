namespace GameshowPro.Mdns.Tests;

[Collection("mDNS network")]
public sealed class MdnsMembershipRecoveryTests
{
    private static readonly MdnsAddress s_previous = new("adapter", 11, IPAddress.Parse("169.254.1.130"));
    private static readonly MdnsAddress s_current = new("adapter", 11, IPAddress.Parse("10.0.1.106"));
    private static readonly MdnsAddress s_healthy4 = new("healthy", 12, IPAddress.Parse("192.0.2.20"));
    private static readonly MdnsAddress s_healthy6 = new("healthy", 12, IPAddress.Parse("fd00::20"));

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FailedLeaveRequiresRealCleanupAndJoin(bool kernelKeptMembership)
    {
        bool joined = false;
        int joins = 0;
        int drops = 0;
        MdnsMemberships memberships = new(false, (endpoint, operation) =>
        {
            if (operation == SocketOptionName.DropMembership)
            {
                drops++;
                if (endpoint == s_previous)
                {
                    joined = kernelKeptMembership;
                    throw new SocketException((int)SocketError.InvalidArgument);
                }
                if (!joined) { throw new SocketException((int)SocketError.InvalidArgument); }
                joined = false;
                return;
            }

            joins++;
            if (joined) { throw new SocketException((int)SocketError.InvalidArgument); }
            joined = true;
        });
        Assert.Null(memberships.Reconcile([s_previous], (_, _, _, _, _) => { }));

        Assert.Null(memberships.Reconcile([s_current], (_, _, _, _, _) => { }));

        Assert.True(memberships.IsJoined(s_current));
        Assert.Equal(2, joins);
        Assert.Equal(2, drops);
    }

    [Fact]
    public void IndexJoinSurvivesRenumberingButNotIndexReuse()
    {
        List<(MdnsAddress Address, SocketOptionName Option)> operations = [];
        MdnsMemberships memberships = new(true, (endpoint, operation) => operations.Add((endpoint, operation)));
        MdnsAddress replacement = s_current with { InterfaceId = "different-adapter" };
        Assert.Null(memberships.Reconcile([s_previous], (_, _, _, _, _) => { }));
        Assert.Null(memberships.Reconcile([s_current], (_, _, _, _, _) => { }));
        _ = Assert.Single(operations);
        Assert.True(memberships.IsJoined(s_current));

        Assert.Null(memberships.Reconcile([replacement], (_, _, _, _, _) => { }));

        Assert.False(memberships.IsJoined(s_current));
        Assert.True(memberships.IsJoined(replacement));
        Assert.Equal([(s_previous, SocketOptionName.AddMembership), (s_previous, SocketOptionName.DropMembership),
            (replacement, SocketOptionName.AddMembership)], operations);
    }

    [Fact]
    public async Task RetainedMembershipRebuildsIpv4WithoutTouchingIpv6()
    {
        List<MdnsAddress> addresses = [s_previous, s_healthy4, s_healthy6];
        Dictionary<Socket, HashSet<int>> joined = [];
        List<(MdnsAddress Endpoint, DnsMessage Message)> sent = [];
        using IDisposable transport = MdnsRuntime.InstallTestTransport(addresses, (endpoint, bytes, _) =>
        {
            Assert.True(DnsCodec.TryRead(bytes, out DnsMessage? message));
            sent.Add((endpoint, message!));
        }, () => DateTimeOffset.UtcNow, Delay, Membership);

        await using MdnsRegistration registration = await Register();
        Socket original4 = Assert.Single(joined.Keys, socket => socket.AddressFamily == AddressFamily.InterNetwork);
        Socket original6 = Assert.Single(joined.Keys, socket => socket.AddressFamily == AddressFamily.InterNetworkV6);
        Assert.Null(registration.Failure);

        Assert.True(addresses.Remove(s_previous));
        MdnsRuntime.ReconcileForTest();
        addresses.Add(s_current);
        MdnsRuntime.ReconcileForTest();

        Assert.Null(registration.Failure);
        Assert.Null(registration.InterfaceProblem);
        Assert.True(original4.SafeHandle.IsClosed);
        Assert.False(original6.SafeHandle.IsClosed);
        Assert.Equal(3, joined.Count);
        Assert.Contains(sent, packet => packet.Endpoint == s_current &&
            packet.Message.Answers.Any(record => record.Type == DnsTypes.A && record.Ttl > 0));

        void Membership(Socket socket, MdnsAddress endpoint, SocketOptionName operation)
        {
            if (!joined.TryGetValue(socket, out HashSet<int>? indices))
            {
                indices = [];
                joined.Add(socket, indices);
            }

            if (operation == SocketOptionName.DropMembership)
            {
                Assert.Equal(s_previous.InterfaceIndex, endpoint.InterfaceIndex);
                throw new SocketException((int)SocketError.InvalidArgument);
            }
            if (!indices.Add(endpoint.InterfaceIndex)) { throw new SocketException((int)SocketError.InvalidArgument); }
        }
    }

    [Fact]
    public async Task GenuineJoinFailureAndFailedBindDoNotRebuildHealthyReceiver()
    {
        List<MdnsAddress> addresses = [s_healthy4, s_healthy6];
        HashSet<Socket> receivers = [];
        int recoveredJoinCount = 0;
        bool failJoin = true;
        bool failBind = true;
        using IDisposable transport = MdnsRuntime.InstallTestTransport(addresses, (_, _, _) => { },
            () => DateTimeOffset.UtcNow, Delay, (socket, endpoint, operation) =>
            {
                _ = receivers.Add(socket);
                if (endpoint != s_current || operation != SocketOptionName.AddMembership) { return; }
                if (failJoin) { throw new SocketException((int)SocketError.InvalidArgument); }
                recoveredJoinCount++;
            }, endpoint =>
            {
                if (endpoint == s_current && failBind)
                {
                    throw new SocketException((int)SocketError.AddressNotAvailable);
                }
            });

        await using MdnsRegistration registration = await Register();
        addresses.Add(s_current);
        MdnsRuntime.ReconcileForTest();
        Assert.Null(registration.Failure);
        Assert.Contains(s_current.Address.ToString(), registration.InterfaceProblem);
        Assert.Equal(2, receivers.Count);

        failJoin = false;
        MdnsRuntime.ReconcileForTest();
        Assert.Contains(s_current.Address.ToString(), registration.InterfaceProblem);
        Assert.Equal(1, recoveredJoinCount);
        failBind = false;
        MdnsRuntime.ReconcileForTest();
        Assert.Null(registration.InterfaceProblem);
        Assert.Equal(1, recoveredJoinCount);
        Assert.Equal(2, receivers.Count);
    }

    [Fact]
    public async Task FailedCandidateIsDisposedAndRebuildBackoffPreservesHealthyScopes()
    {
        List<MdnsAddress> addresses = [s_previous, s_healthy4, s_healthy6];
        Dictionary<Socket, HashSet<int>> joined = [];
        DateTimeOffset now = DateTimeOffset.UtcNow;
        bool allowReplacement = false;
        using IDisposable transport = MdnsRuntime.InstallTestTransport(addresses, (_, _, _) => { },
            () => now, Delay, Membership);

        await using MdnsRegistration registration = await Register();
        Socket original4 = Assert.Single(joined.Keys, socket => socket.AddressFamily == AddressFamily.InterNetwork);
        Assert.True(addresses.Remove(s_previous));
        MdnsRuntime.ReconcileForTest();
        addresses.Add(s_current);
        MdnsRuntime.ReconcileForTest();
        Assert.Null(registration.Failure);
        Assert.Contains(s_current.Address.ToString(), registration.InterfaceProblem);
        Assert.False(original4.SafeHandle.IsClosed);
        Socket failed = Assert.Single(joined.Keys, socket =>
            socket.AddressFamily == AddressFamily.InterNetwork && !ReferenceEquals(original4, socket));
        Assert.True(failed.SafeHandle.IsClosed);

        allowReplacement = true;
        for (int i = 0; i < 10; ++i) { MdnsRuntime.ReconcileForTest(); }
        Assert.Equal(3, joined.Count);
        Assert.False(original4.SafeHandle.IsClosed);
        now += TimeSpan.FromMinutes(1);
        MdnsRuntime.ReconcileForTest();

        Assert.Equal(4, joined.Count);
        Assert.True(original4.SafeHandle.IsClosed);
        Assert.Null(registration.InterfaceProblem);

        void Membership(Socket socket, MdnsAddress endpoint, SocketOptionName operation)
        {
            if (!joined.TryGetValue(socket, out HashSet<int>? indices))
            {
                indices = [];
                joined.Add(socket, indices);
            }

            if (operation == SocketOptionName.DropMembership ||
                endpoint == s_current && !allowReplacement ||
                !indices.Add(endpoint.InterfaceIndex))
            {
                throw new SocketException((int)SocketError.InvalidArgument);
            }
        }
    }


    private static Task<MdnsRegistration> Register() => MdnsRuntime.RegisterAsync(
        new("recovery", "_recovery", "tcp", 49421, new Dictionary<string, string>(), "recovery"),
        new(null, null), NullLogger.Instance);

    private static Task Delay(TimeSpan duration) => duration < TimeSpan.FromSeconds(1)
        ? Task.CompletedTask : Task.Delay(Timeout.InfiniteTimeSpan);
}
