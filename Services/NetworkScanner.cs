using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using NetworkDeviceScanner.Models;

namespace NetworkDeviceScanner.Services;

/// <summary>
/// Bir ağ kartının alt ağını tarar: ICMP ping + ARP (SendARP) ile cihazları bulur,
/// ardından DNS / NetBIOS / mDNS ile isimleri, SSDP ile UPnP bilgilerini toplar.
/// Olaylar arka plan iş parçacıklarından tetiklenir.
/// </summary>
public sealed class NetworkScanner
{
    internal static readonly HttpClient Http = new(new HttpClientHandler
    {
        ServerCertificateCustomValidationCallback = (_, _, _, _) => true,
    })
    { Timeout = TimeSpan.FromSeconds(5) };

    public event Action<DeviceInfo>? DeviceFound;
    public event Action<DeviceInfo>? DeviceUpdated;
    public event Action<int, int>? ProgressChanged;
    public event Action<string>? StatusChanged;

    public async Task<IReadOnlyCollection<DeviceInfo>> ScanAsync(NicInfo nic, CancellationToken ct)
    {
        var range = NetworkHelper.GetHostRange(nic.Address, nic.PrefixLength);
        var devices = new ConcurrentDictionary<string, DeviceInfo>();

        StatusChanged?.Invoke(range.Truncated
            ? $"Alt ağ çok geniş (/{nic.PrefixLength}); yalnızca {range.First} – {range.Last} aralığı taranıyor..."
            : $"{range.First} – {range.Last} aralığı taranıyor ({range.Hosts.Count} adres)...");

        // SSDP keşfi, ping taramasıyla paralel yürür.
        var ssdpTask = DiscoverSsdpSafeAsync(nic, ct);

        var self = new DeviceInfo
        {
            Ip = nic.Address,
            Mac = string.IsNullOrEmpty(nic.Mac) ? null : nic.Mac,
            HostName = Dns.GetHostName(),
            IsSelf = true,
            RespondsToPing = true,
            RoundTripMs = 0,
        };
        self.Vendor = OuiLookup.Lookup(self.Mac);
        devices[self.Ip.ToString()] = self;
        DeviceFound?.Invoke(self);

        var targets = range.Hosts.Where(h => !h.Equals(nic.Address)).ToList();
        int done = 0;
        using (var sem = new SemaphoreSlim(128))
        {
            var tasks = targets.Select(async ip =>
            {
                await sem.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    var d = await ProbeAsync(ip, nic, ct).ConfigureAwait(false);
                    if (d != null && devices.TryAdd(ip.ToString(), d))
                        DeviceFound?.Invoke(d);
                }
                finally
                {
                    sem.Release();
                    ProgressChanged?.Invoke(Interlocked.Increment(ref done), targets.Count);
                }
            });
            await Task.WhenAll(tasks).ConfigureAwait(false);
        }

        ct.ThrowIfCancellationRequested();
        StatusChanged?.Invoke($"{devices.Count} cihaz bulundu. İsimler çözümleniyor (DNS / NetBIOS / mDNS)...");

        // Multicast mDNS keşfi isim çözümlemeyle paralel yürür.
        var mdnsTask = DiscoverMdnsSafeAsync(nic, devices.Values.Where(d => !d.IsSelf).Select(d => d.Ip).ToList(), ct);

        using (var sem = new SemaphoreSlim(48))
        {
            await Task.WhenAll(devices.Values.Where(d => !d.IsSelf).Select(async d =>
            {
                await sem.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    await ResolveNamesAsync(d, ct).ConfigureAwait(false);
                    DeviceUpdated?.Invoke(d);
                }
                finally { sem.Release(); }
            })).ConfigureAwait(false);
        }

        foreach (var (ipText, info) in await mdnsTask.ConfigureAwait(false))
        {
            if (!IPAddress.TryParse(ipText, out var ip) || ip.Equals(nic.Address)) continue;
            if (devices.TryGetValue(ipText, out var d))
            {
                d.Mdns = info;
                d.MdnsName ??= info.HostName;
                DeviceUpdated?.Invoke(d);
            }
            else if (NetworkHelper.IsInSubnet(ip, nic.Address, range.ScanPrefix))
            {
                var nd = new DeviceInfo { Ip = ip, Mdns = info, MdnsName = info.HostName, IsGateway = nic.Gateways.Contains(ip) };
                if (devices.TryAdd(ipText, nd)) DeviceFound?.Invoke(nd);
            }
        }

        // Çevrimdışı kayıtta bulunmayan üreticiler (yeni tahsis edilmiş OUI'ler) çevrimiçi tamamlanır.
        var unknown = devices.Values.Where(d => OuiLookup.NeedsOnline(d.Mac)).ToList();
        var onlineTask = Task.Run(async () =>
        {
            foreach (var d in unknown)
            {
                ct.ThrowIfCancellationRequested();
                var v = await OuiLookup.LookupOnlineAsync(d.Mac!, ct).ConfigureAwait(false);
                if (v != null)
                {
                    d.Vendor = v;
                    DeviceUpdated?.Invoke(d);
                }
            }
        }, ct);

        ct.ThrowIfCancellationRequested();
        StatusChanged?.Invoke("UPnP / SSDP bilgileri toplanıyor...");

        var ssdp = await ssdpTask.ConfigureAwait(false);
        foreach (var (ipText, info) in ssdp)
        {
            if (!IPAddress.TryParse(ipText, out var ip)) continue;
            if (devices.TryGetValue(ipText, out var d))
            {
                d.Ssdp = info;
            }
            else if (NetworkHelper.IsInSubnet(ip, nic.Address, range.ScanPrefix))
            {
                // Ping ve ARP'ye yanıt vermeyip SSDP'ye yanıt veren cihaz.
                var nd = new DeviceInfo { Ip = ip, Ssdp = info, IsGateway = nic.Gateways.Contains(ip) };
                if (devices.TryAdd(ipText, nd)) DeviceFound?.Invoke(nd);
            }
        }

        await Task.WhenAll(devices.Values.Where(d => d.Ssdp != null).Select(async d =>
        {
            try
            {
                await SsdpDiscovery.LoadDescriptionAsync(d.Ssdp!, Http, ct).ConfigureAwait(false);
                DeviceUpdated?.Invoke(d);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch { /* yoksay */ }
        })).ConfigureAwait(false);

        if (unknown.Count > 0)
            StatusChanged?.Invoke($"{unknown.Count} cihazın üreticisi çevrimiçi sorgulanıyor...");
        try { await onlineTask.ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { /* çevrimiçi sorgu isteğe bağlı */ }

        return devices.Values.ToList();
    }

    private static async Task<Dictionary<string, SsdpInfo>> DiscoverSsdpSafeAsync(NicInfo nic, CancellationToken ct)
    {
        try
        {
            return await SsdpDiscovery.DiscoverAsync(nic.Address, SsdpDiscovery.MulticastEndPoint,
                TimeSpan.FromSeconds(4), ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return []; }
    }

    private static async Task<Dictionary<string, MdnsDeviceInfo>> DiscoverMdnsSafeAsync(
        NicInfo nic, IReadOnlyCollection<IPAddress> targets, CancellationToken ct)
    {
        try
        {
            return await MdnsDiscovery.DiscoverAsync(nic.Address, targets, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return []; }
    }

    private static async Task<DeviceInfo?> ProbeAsync(IPAddress ip, NicInfo nic, CancellationToken ct)
    {
        var pingTask = PingAsync(ip, 1000, ct);
        var arpTask = Task.Run(() => NetworkHelper.GetMacAddress(ip, nic.Address), ct);

        PingReply? reply = await pingTask.ConfigureAwait(false);
        string? mac = null;
        try { mac = await arpTask.ConfigureAwait(false); }
        catch (OperationCanceledException) { throw; }
        catch { /* yoksay */ }

        ct.ThrowIfCancellationRequested();
        if (reply == null && mac == null) return null;

        return new DeviceInfo
        {
            Ip = ip,
            Mac = mac,
            Vendor = OuiLookup.Lookup(mac),
            RespondsToPing = reply != null,
            RoundTripMs = reply?.RoundtripTime,
            Ttl = reply?.Options?.Ttl,
            IsGateway = nic.Gateways.Contains(ip),
        };
    }

    public static async Task<PingReply?> PingAsync(IPAddress ip, int timeoutMs, CancellationToken ct)
    {
        using var ping = new Ping();
        try
        {
            var r = await ping.SendPingAsync(ip, TimeSpan.FromMilliseconds(timeoutMs), new byte[32], null, ct)
                .ConfigureAwait(false);
            return r.Status == IPStatus.Success ? r : null;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return null; }
    }

    public static async Task<string?> ResolveDnsAsync(IPAddress ip, CancellationToken ct)
    {
        try
        {
            var entry = await Dns.GetHostEntryAsync(ip).WaitAsync(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(entry.HostName) && entry.HostName != ip.ToString())
                return entry.HostName;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { /* çözümlenemedi */ }
        return null;
    }

    private static async Task ResolveNamesAsync(DeviceInfo d, CancellationToken ct)
    {
        var dnsTask = ResolveDnsAsync(d.Ip, ct);
        var nbTask = NetBiosResolver.QueryAsync(d.Ip, 1200, ct);
        var mdnsTask = MdnsClient.ReverseLookupAsync(d.Ip, 1200, ct);
        await Task.WhenAll(dnsTask, nbTask, mdnsTask).ConfigureAwait(false);

        d.DnsName = dnsTask.Result;
        if (nbTask.Result is { } nb)
        {
            d.NetBiosName = nb.ComputerName;
            d.Workgroup = nb.Workgroup;
            if (d.Mac == null && nb.Mac != null)
            {
                d.Mac = nb.Mac;
                d.Vendor ??= OuiLookup.Lookup(nb.Mac);
            }
        }
        d.MdnsName = mdnsTask.Result?.TrimEnd('.');
    }
}
