using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace NetworkDeviceScanner.Services;

/// <summary>mDNS (Bonjour / Avahi) ile bir cihaz hakkında öğrenilenler.</summary>
public sealed class MdnsDeviceInfo
{
    public string? HostName { get; set; }
    public string? FriendlyName { get; set; }
    public string? Model { get; set; }
    public List<string> ServiceTypes { get; } = [];
    public List<MdnsInstance> Instances { get; } = [];
    public List<DnsRecord> Records { get; } = [];
}

public sealed record MdnsInstance(string ServiceType, string Name, string? Target, string? Txt);

/// <summary>
/// Çok noktaya yayın (224.0.0.251:5353) mDNS keşfi: ters PTR sorguları + DNS-SD servis taraması.
/// Sorgular kısa ömürlü bir kaynak portundan gönderildiği için ("legacy unicast") yanıtlar doğrudan bize gelir.
/// </summary>
public static partial class MdnsDiscovery
{
    private static readonly IPEndPoint Group = new(IPAddress.Parse("224.0.0.251"), 5353);

    // Ad seçiminde öncelik: insanların verdiği cihaz adlarını yayınlayan servisler.
    private static readonly string[] FriendlyServicePriority =
    [
        "_companion-link._tcp", "_airplay._tcp", "_googlecast._tcp", "_androidtvremote2._tcp",
        "_raop._tcp", "_sleep-proxy._udp",
        // Bilgisayar / sunucu adları (yazıcı paylaşan bir sunucuda kuyruk adından önce gelmeli)
        "_smb._tcp", "_workstation._tcp", "_afpovertcp._tcp", "_sftp-ssh._tcp", "_ssh._tcp", "_device-info._tcp",
        "_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp",
        "_hap._tcp", "_spotify-connect._tcp", "_http._tcp",
    ];

    public static async Task<Dictionary<string, MdnsDeviceInfo>> DiscoverAsync(
        IPAddress localIp, IReadOnlyCollection<IPAddress> targets, CancellationToken ct)
    {
        var received = new List<(IPAddress From, DnsRecord Record)>();
        using var udp = new UdpClient(new IPEndPoint(localIp, 0));
        try
        {
            udp.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, localIp.GetAddressBytes());
            udp.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 255);
        }
        catch { /* yoksay */ }

        // 1. tur: servis türleri + her hedef için ters (PTR) ad sorgusu (multicast ve doğrudan).
        await SendAsync(udp, Query("_services._dns-sd._udp.local", MdnsClient.TypePtr), Group, ct);
        foreach (var ip in targets)
        {
            var q = Query(MdnsClient.ReverseName(ip), MdnsClient.TypePtr);
            await SendAsync(udp, q, Group, ct);
            await SendAsync(udp, q, new IPEndPoint(ip, 5353), ct);
        }
        await ReceiveAsync(udp, received, TimeSpan.FromMilliseconds(2500), ct);

        // 2. tur: bulunan her servis türünün örnekleri (SRV/TXT/A ek kayıtlarla gelir).
        var types = received.Where(r => r.Record.Type == MdnsClient.TypePtr &&
                                        r.Record.Name.Equals("_services._dns-sd._udp.local", StringComparison.OrdinalIgnoreCase))
            .Select(r => r.Record.Data).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var t in types)
            await SendAsync(udp, Query(t, MdnsClient.TypePtr), Group, ct);
        if (types.Count > 0)
            await ReceiveAsync(udp, received, TimeSpan.FromMilliseconds(2500), ct);

        return Build(received);
    }

    private static async Task SendAsync(UdpClient udp, byte[] data, IPEndPoint ep, CancellationToken ct)
    {
        try { await udp.SendAsync(data, ep, ct).ConfigureAwait(false); }
        catch (SocketException) { /* yoksay */ }
    }

    private static async Task ReceiveAsync(UdpClient udp, List<(IPAddress, DnsRecord)> into, TimeSpan duration, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(duration);
        while (true)
        {
            try
            {
                var res = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
                foreach (var r in MdnsClient.Parse(res.Buffer))
                    into.Add((res.RemoteEndPoint.Address, r));
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return; }
            catch (SocketException) { /* ICMP hatası vb. */ }
        }
    }

    private static byte[] Query(string name, int type)
    {
        var p = new List<byte> { 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (var label in name.TrimEnd('.').Split('.'))
        {
            var b = Encoding.UTF8.GetBytes(label);
            p.Add((byte)b.Length);
            p.AddRange(b);
        }
        p.Add(0);
        p.Add((byte)(type >> 8));
        p.Add((byte)type);
        p.Add(0);
        p.Add(1);
        return p.ToArray();
    }

    // ------------------------------------------------------------------ Sonuçları cihazlara göre topla

    private static Dictionary<string, MdnsDeviceInfo> Build(List<(IPAddress From, DnsRecord Record)> received)
    {
        var result = new Dictionary<string, MdnsDeviceInfo>();

        // A kayıtları: ad -> IP (bir yanıtlayıcı başka cihazlar adına da yanıt verebilir).
        var aMap = received.Where(r => r.Record.Type == 1)
            .GroupBy(r => r.Record.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().Record.Data, StringComparer.OrdinalIgnoreCase);

        foreach (var group in received.GroupBy(r => r.From.ToString()))
        {
            var recs = group.Select(g => g.Record).DistinctBy(r => (r.Type, r.Name, r.Data)).ToList();
            var info = new MdnsDeviceInfo();
            info.Records.AddRange(recs);

            // Ters ad (PTR x.x.x.x.in-addr.arpa) veya kendi IP'sine işaret eden A kaydı.
            string ip = group.Key;
            string rev = MdnsClient.ReverseName(IPAddress.Parse(ip));
            var hostCandidates = recs.Where(r => r.Type == MdnsClient.TypePtr && r.Name.Equals(rev, StringComparison.OrdinalIgnoreCase))
                .Select(r => r.Data)
                .Concat(recs.Where(r => r.Type == 1 && r.Data == ip).Select(r => r.Name))
                .Select(h => h.TrimEnd('.'))
                .ToList();
            info.HostName = hostCandidates.FirstOrDefault(h => !LooksGenerated(h)) ?? hostCandidates.FirstOrDefault();

            // Servis örnekleri
            var instanceFullNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var ptr in recs.Where(r => r.Type == MdnsClient.TypePtr && r.Name.StartsWith('_') &&
                                                !r.Name.StartsWith("_services.", StringComparison.OrdinalIgnoreCase)))
            {
                string type = TrimLocal(ptr.Name);
                if (!info.ServiceTypes.Contains(type)) info.ServiceTypes.Add(type);
                string inst = ptr.Data;
                if (!instanceFullNames.Add(inst)) continue;
                string name = inst.EndsWith("." + ptr.Name, StringComparison.OrdinalIgnoreCase)
                    ? inst[..^(ptr.Name.Length + 1)]
                    : inst;
                var srv = recs.FirstOrDefault(r => r.Type == MdnsClient.TypeSrv && r.Name.Equals(inst, StringComparison.OrdinalIgnoreCase));
                var txt = recs.FirstOrDefault(r => r.Type == MdnsClient.TypeTxt && r.Name.Equals(inst, StringComparison.OrdinalIgnoreCase));
                info.Instances.Add(new MdnsInstance(type, name, srv?.Data, txt?.Data));

                // SRV hedefi bu cihazın ana makine adı olabilir.
                if (srv != null && info.HostName == null && srv.Data.LastIndexOf(':') is var colon and > 0)
                {
                    var target = srv.Data[..colon];
                    if (aMap.TryGetValue(target, out var a) && a == ip) info.HostName = target.TrimEnd('.');
                }
            }
            // device-info gibi PTR olmadan yalnızca TXT ile gelen kayıtlar
            foreach (var txt in recs.Where(r => r.Type == MdnsClient.TypeTxt && !instanceFullNames.Contains(r.Name)))
            {
                var parts = txt.Name.Split("._", 2);
                if (parts.Length == 2)
                    info.Instances.Add(new MdnsInstance("_" + TrimLocal(parts[1]), parts[0], null, txt.Data));
            }

            info.FriendlyName = PickFriendly(info);
            info.Model = PickModel(info);

            if (info.HostName != null || info.Instances.Count > 0)
                result[ip] = info;
        }
        return result;
    }

    private static string? PickFriendly(MdnsDeviceInfo info)
    {
        // Google Cast: TXT içindeki "fn" kullanıcı tarafından verilen addır.
        foreach (var i in info.Instances.Where(i => i.ServiceType.StartsWith("_googlecast")))
            if (TxtValue(i.Txt, "fn") is { Length: > 0 } fn) return fn;

        foreach (var svc in FriendlyServicePriority)
        {
            foreach (var i in info.Instances.Where(i => i.ServiceType.Equals(svc, StringComparison.OrdinalIgnoreCase)))
            {
                var name = i.Name;
                // RAOP: "AABBCCDDEEFF@Oturma Odası"
                int at = name.IndexOf('@');
                if (svc == "_raop._tcp" && at >= 0) name = name[(at + 1)..];
                // "Yazıcı @ makine" biçimi korunur.
                if (!LooksGenerated(name)) return name.Trim();
            }
        }
        foreach (var i in info.Instances)
            if (!LooksGenerated(i.Name)) return i.Name.Trim();

        return info.HostName != null && !LooksGenerated(info.HostName) ? TrimLocal(info.HostName) : null;
    }

    private static string? PickModel(MdnsDeviceInfo info)
    {
        string? manufacturer = null;
        foreach (var i in info.Instances)
            manufacturer ??= TxtValue(i.Txt, "manufacturer");
        foreach (var key in new[] { "md", "ty", "model", "product", "usb_MDL" })
            foreach (var i in info.Instances)
                if (TxtValue(i.Txt, key) is { Length: > 0 } v)
                {
                    v = v.Trim('(', ')');
                    return manufacturer != null && !v.Contains(manufacturer, StringComparison.OrdinalIgnoreCase)
                        ? $"{manufacturer} {v}" : v;
                }
        return manufacturer;
    }

    public static string? TxtValue(string? txt, string key)
    {
        if (string.IsNullOrEmpty(txt)) return null;
        foreach (var part in txt.Split("; "))
        {
            int eq = part.IndexOf('=');
            if (eq > 0 && part[..eq].Equals(key, StringComparison.OrdinalIgnoreCase))
                return part[(eq + 1)..].Trim();
        }
        return null;
    }

    private static string TrimLocal(string s)
    {
        s = s.TrimEnd('.');
        return s.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ? s[..^6] : s;
    }

    /// <summary>UUID / uzun onaltılık kimlik gibi makine üretimi adlar.</summary>
    public static bool LooksGenerated(string name) => GeneratedRegex().IsMatch(name);

    [GeneratedRegex(@"[0-9a-fA-F]{16,}|^[0-9a-fA-F-]{20,}(\.local)?$")]
    private static partial Regex GeneratedRegex();
}
