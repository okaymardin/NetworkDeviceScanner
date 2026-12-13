using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace NetworkDeviceScanner.Services;

/// <summary>Bir cihazın DHCP isteğinden öğrenilenler.</summary>
public sealed class DhcpClientInfo
{
    public required string Mac { get; init; }
    public string? HostName { get; set; }
    public string? Fqdn { get; set; }
    public string? VendorClass { get; set; }
    public string? RequestedIp { get; set; }
    public string? ClientIp { get; set; }
    public string? MessageType { get; set; }
    public string? ParameterList { get; set; }
    public DateTime LastSeen { get; set; }
    public int Count { get; set; }

    public string? BestName => HostName ?? Fqdn;

    /// <summary>DHCP "vendor class" (seçenek 60) değerinden işletim sistemi tahmini.</summary>
    public string? OsHint => VendorClass switch
    {
        null => null,
        var v when v.StartsWith("android-dhcp", StringComparison.OrdinalIgnoreCase) => $"Android {v[(v.LastIndexOf('-') + 1)..]}",
        var v when v.StartsWith("MSFT", StringComparison.OrdinalIgnoreCase) => "Windows",
        var v when v.StartsWith("udhcp", StringComparison.OrdinalIgnoreCase) => "Gömülü Linux (BusyBox udhcp)",
        var v when v.StartsWith("dhcpcd", StringComparison.OrdinalIgnoreCase) => "Linux / Android (dhcpcd)",
        var v when v.Contains("Cisco", StringComparison.OrdinalIgnoreCase) => "Cisco cihazı",
        _ => null,
    };
}

/// <summary>
/// UDP 67'yi pasif dinleyerek ağdaki cihazların yayınladığı DHCP isteklerini (DISCOVER / REQUEST / INFORM)
/// yakalar. Cihazlar bu isteklerde çoğu zaman kendi adlarını (seçenek 12) gönderir.
/// Veriler yalnızca bellekte tutulur.
/// </summary>
public sealed class DhcpListener : IDisposable
{
    public static DhcpListener Instance { get; } = new();

    private readonly ConcurrentDictionary<string, DhcpClientInfo> _clients = new(StringComparer.OrdinalIgnoreCase);
    private UdpClient? _udp;
    private CancellationTokenSource? _cts;

    public event Action<DhcpClientInfo>? ClientSeen;

    public bool IsRunning { get; private set; }
    public string? Error { get; private set; }
    public int NamedCount => _clients.Values.Count(c => c.BestName != null);

    public DhcpClientInfo? Get(string? mac)
    {
        if (string.IsNullOrEmpty(mac)) return null;
        return _clients.TryGetValue(mac, out var c) ? c : null;
    }

    public void Start()
    {
        if (IsRunning) return;
        try
        {
            var udp = new UdpClient(AddressFamily.InterNetwork);
            udp.Client.ExclusiveAddressUse = false;
            udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            udp.EnableBroadcast = true;
            udp.Client.Bind(new IPEndPoint(IPAddress.Any, 67));
            _udp = udp;
            _cts = new CancellationTokenSource();
            IsRunning = true;
            Error = null;
            _ = Task.Run(() => LoopAsync(udp, _cts.Token));
        }
        catch (Exception ex)
        {
            Error = ex is SocketException { SocketErrorCode: SocketError.AddressAlreadyInUse or SocketError.AccessDenied }
                ? "UDP 67 portu başka bir uygulama tarafından kullanılıyor"
                : ex.Message;
            IsRunning = false;
        }
    }

    private async Task LoopAsync(UdpClient udp, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            UdpReceiveResult res;
            try { res = await udp.ReceiveAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) { continue; }

            try
            {
                if (Parse(res.Buffer) is { } info) Merge(info);
            }
            catch { /* bozuk paket */ }
        }
    }

    private void Merge(DhcpClientInfo p)
    {
        var c = _clients.GetOrAdd(p.Mac, _ => new DhcpClientInfo { Mac = p.Mac });
        lock (c)
        {
            c.HostName = p.HostName ?? c.HostName;
            c.Fqdn = p.Fqdn ?? c.Fqdn;
            c.VendorClass = p.VendorClass ?? c.VendorClass;
            c.RequestedIp = p.RequestedIp ?? c.RequestedIp;
            c.ClientIp = p.ClientIp ?? c.ClientIp;
            c.MessageType = p.MessageType;
            c.ParameterList = p.ParameterList ?? c.ParameterList;
            c.LastSeen = DateTime.Now;
            c.Count++;
        }
        ClientSeen?.Invoke(c);
    }

    public static DhcpClientInfo? Parse(byte[] b)
    {
        // BOOTREQUEST, Ethernet (htype 1, hlen 6), sihirli çerez 99.130.83.99
        if (b.Length < 244 || b[0] != 1 || b[1] != 1 || b[2] != 6) return null;
        if (b[236] != 99 || b[237] != 130 || b[238] != 83 || b[239] != 99) return null;

        var mac = NetworkHelper.FormatMac(b[28..34]);
        if (mac == null) return null;

        var info = new DhcpClientInfo { Mac = mac };
        var ciaddr = new IPAddress(b.AsSpan(12, 4));
        if (!ciaddr.Equals(IPAddress.Any)) info.ClientIp = ciaddr.ToString();

        int o = 240;
        while (o < b.Length)
        {
            byte code = b[o++];
            if (code == 0) continue;     // dolgu
            if (code == 255) break;      // son
            if (o >= b.Length) break;
            int len = b[o++];
            if (o + len > b.Length) break;
            var v = b.AsSpan(o, len);
            switch (code)
            {
                case 12: info.HostName = Clean(v); break;
                case 50 when len == 4: info.RequestedIp = new IPAddress(v).ToString(); break;
                case 53 when len >= 1:
                    info.MessageType = v[0] switch
                    {
                        1 => "DISCOVER", 3 => "REQUEST", 4 => "DECLINE", 7 => "RELEASE", 8 => "INFORM", _ => $"Tür {v[0]}",
                    };
                    break;
                case 55: info.ParameterList = string.Join(",", v.ToArray()); break;
                case 60: info.VendorClass = Clean(v); break;
                case 81 when len > 3:
                    info.Fqdn = (v[0] & 0x04) != 0 ? DecodeLabels(v[3..]) : Clean(v[3..]);
                    break;
            }
            o += len;
        }
        return info;
    }

    private static string? DecodeLabels(ReadOnlySpan<byte> v)
    {
        var labels = new List<string>();
        int i = 0;
        while (i < v.Length && v[i] != 0 && i + 1 + v[i] <= v.Length)
        {
            labels.Add(Encoding.UTF8.GetString(v.Slice(i + 1, v[i])));
            i += v[i] + 1;
        }
        return labels.Count > 0 ? string.Join(".", labels) : null;
    }

    private static string? Clean(ReadOnlySpan<byte> v)
    {
        var s = Encoding.UTF8.GetString(v).Trim('\0', ' ', '.');
        var sb = new StringBuilder(s.Length);
        foreach (var ch in s) if (!char.IsControl(ch)) sb.Append(ch);
        return sb.Length > 0 ? sb.ToString() : null;
    }

    public void Dispose()
    {
        _cts?.Cancel();
        _udp?.Dispose();
        IsRunning = false;
    }
}
