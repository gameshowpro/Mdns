namespace GameshowPro.Mdns.Internal;

/// <summary>Tracks kernel membership separately from the senders bound to individual addresses.</summary>
internal sealed class MdnsMemberships(
    bool indexBased,
    Action<MdnsAddress, SocketOptionName> setOption)
{
    private sealed record Membership(MdnsAddress Joined, int References);
    private const int MaxUncertainMemberships = 32;
    private readonly Dictionary<int, Membership> _memberships = [];
    private bool _forgotUncertainMembership;

    // A zero reference count represents a failed drop. Only a successful drop or a
    // successful new join can resolve the uncertainty without closing the receiver.
    internal bool NeedsCompaction => _forgotUncertainMembership ||
        _memberships.Count(pair => pair.Value.References == 0) >= MaxUncertainMemberships;

    internal bool IsJoined(MdnsAddress endpoint) =>
        _memberships.TryGetValue(endpoint.InterfaceIndex, out Membership? membership) &&
        membership.References > 0 && SameAdapter(membership.Joined, endpoint);

    internal MdnsAddress? Reconcile(IReadOnlyList<MdnsAddress> desired,
        Action<MdnsAddress, MdnsAddress?, string, int, Exception?> report)
    {
        Dictionary<int, MdnsAddress[]> adapters = desired.GroupBy(address => address.InterfaceIndex)
            .ToDictionary(group => group.Key, group => group.ToArray());
        MdnsAddress? unresolved = null;
        foreach ((int index, Membership membership) in _memberships.ToArray())
        {
            MdnsAddress[] endpoints = adapters.GetValueOrDefault(index, []);
            MdnsAddress? current = endpoints.FirstOrDefault();
            if (membership.References > 0 && current is not null && SameAdapter(membership.Joined, current) &&
                (indexBased || endpoints.Any(endpoint => endpoint.Address.Equals(membership.Joined.Address))))
            {
                _memberships[index] = membership with { References = endpoints.Length };
                _ = adapters.Remove(index);
                continue;
            }

            if (membership.References > 0)
            {
                Drop(membership.Joined, membership.Joined, current, membership.References, report);
            }
        }

        foreach ((int index, MdnsAddress[] endpoints) in adapters)
        {
            MdnsAddress current = endpoints[0];
            MdnsAddress? previous = _memberships.GetValueOrDefault(index)?.Joined;
            if (previous is not null || _forgotUncertainMembership)
            {
                // This is a bounded cleanup attempt against the current adapter.
                // A failed drop is not evidence that a membership exists or is absent.
                if (previous is null)
                {
                    previous = current;
                    _memberships[index] = new(current, 0);
                }
                Drop(current, previous, current, 0, report);
            }

            try
            {
                setOption(current, SocketOptionName.AddMembership);
                _memberships[index] = new(current, endpoints.Length);
                report(current, previous, "join", endpoints.Length, null);
                if (previous is not null)
                {
                    report(previous, current, "leave", 0, null);
                }
            }
            catch (Exception exception) when (IsSocketOperationException(exception))
            {
                report(current, previous, "join", 0, exception);
                if (_memberships.ContainsKey(index))
                {
                    unresolved ??= current;
                }
            }
        }
        // If adapter churn outpaces successful compaction, keep a conservative marker.
        // A later adapter with an untracked index must attempt cleanup before joining.
        foreach (int index in _memberships.Where(pair => pair.Value.References == 0)
            .Select(pair => pair.Key).Skip(MaxUncertainMemberships).ToArray())
        {
            _ = _memberships.Remove(index);
            _forgotUncertainMembership = true;
        }
        return unresolved;
    }

    private void Drop(MdnsAddress endpoint, MdnsAddress joined, MdnsAddress? current, int references,
        Action<MdnsAddress, MdnsAddress?, string, int, Exception?> report)
    {
        try
        {
            setOption(endpoint, SocketOptionName.DropMembership);
            _ = _memberships.Remove(endpoint.InterfaceIndex);
            report(joined, current, "leave", references, null);
        }
        catch (Exception exception) when (IsSocketOperationException(exception))
        {
            Membership previous = _memberships[endpoint.InterfaceIndex];
            _memberships[endpoint.InterfaceIndex] = previous with { References = 0 };
            report(joined, current, "leave", references, exception);
        }
    }

    internal static bool IsSocketOperationException(Exception exception) =>
        exception is SocketException or ArgumentException or InvalidOperationException or NotSupportedException;

    private static bool SameAdapter(MdnsAddress first, MdnsAddress second) =>
        string.Equals(first.InterfaceId, second.InterfaceId, StringComparison.OrdinalIgnoreCase);

    internal static void SetSocketMembership(Socket receiver, MdnsAddress endpoint,
        SocketOptionName operation, bool indexBased)
    {
        if (endpoint.Address.AddressFamily == AddressFamily.InterNetwork)
        {
            MulticastOption option = indexBased
                ? new(MdnsAddress.IPv4Group, endpoint.InterfaceIndex)
                : new(MdnsAddress.IPv4Group, endpoint.Address);
            receiver.SetSocketOption(SocketOptionLevel.IP, operation, option);
        }
        else
        {
            receiver.SetSocketOption(SocketOptionLevel.IPv6, operation,
                new IPv6MulticastOption(MdnsAddress.IPv6Group, endpoint.InterfaceIndex));
        }
    }
}
