using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using NetworkDeviceScanner.Models;

namespace NetworkDeviceScanner.Services;

public sealed record HostRange(List<IPAddress> Hosts, IPAddress First, IPAddress Last, int ScanPrefix, bool Truncated);

public static class NetworkHelper
{
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref uint physAddrLen);

    /// <summary>Bundan daha geniş alt ağlarda yalnızca kendi /24 bloğumuz taranır.</summary>
    public const int MinScanPrefix = 22;

    public static List<NicInfo> GetActiveInterfaces()
    {
        var result = new List<NicInfo>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;

            IPInterfaceProperties props;
            try { props = nic.GetIPProperties(); } catch { continue; }

            var ua = props.UnicastAddresses.FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork);
            if (ua == null) continue;

            int prefix = ua.PrefixLength;
            IPAddress mask = ua.IPv4Mask is { } m && !m.Equals(IPAddress.Any) ? m : PrefixToMask(prefix);
            if (prefix <= 0 || prefix > 32) prefix = MaskToPrefix(mask);

            IPv4InterfaceProperties? v4 = null;
            try { v4 = props.GetIPv4Properties(); } catch { /* yok */ }

            List<IPAddress> dhcp = [];
            try { dhcp = props.DhcpServerAddresses.Where(IsV4).ToList(); } catch { /* yok */ }

            result.Add(new NicInfo
            {
                Interface = nic,
                Address = ua.Address,
                Mask = mask,
                PrefixLength = prefix,
                Gateways = props.GatewayAddresses.Select(g => g.Address).Where(IsV4)
                    .Where(g => !g.Equals(IPAddress.Any)).ToList(),
                DnsServers = props.DnsAddresses.ToList(),
                DhcpServers = dhcp,
                Ipv6Addresses = props.UnicastAddresses
                    .Where(a => a.Address.AddressFamily == AddressFamily.InterNetworkV6)
                    .Select(a => a.Address.ToString()).ToList(),
                Mac = FormatMac(nic.GetPhysicalAddress().GetAddressBytes()) ?? "",
                DhcpEnabled = v4?.IsDhcpEnabled ?? false,
                Mtu = v4?.Mtu ?? 0,
                DnsSuffix = string.IsNullOrWhiteSpace(props.DnsSuffix) ? null : props.DnsSuffix,
            });
        }

        FillWifiInfo(result);
        return result;
    }

    private static bool IsV4(IPAddress a) => a.AddressFamily == AddressFamily.InterNetwork;

    // ---------------------------------------------------------------- Alt ağ hesapları

    public static uint ToUInt32(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
    }

    public static IPAddress FromUInt32(uint v) =>
        new([(byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v]);

    public static IPAddress PrefixToMask(int prefix) =>
        FromUInt32(prefix <= 0 ? 0 : uint.MaxValue << (32 - Math.Min(prefix, 32)));

    public static int MaskToPrefix(IPAddress mask) =>
        System.Numerics.BitOperations.PopCount(ToUInt32(mask));

    public static bool IsInSubnet(IPAddress ip, IPAddress network, int prefix)
    {
        uint mask = prefix <= 0 ? 0 : uint.MaxValue << (32 - prefix);
        return (ToUInt32(ip) & mask) == (ToUInt32(network) & mask);
    }

    public static HostRange GetHostRange(IPAddress ip, int prefix)
    {
        int p = prefix;
        bool truncated = false;
        if (p < MinScanPrefix) { p = 24; truncated = true; }

        uint ipU = ToUInt32(ip);
        uint mask = uint.MaxValue << (32 - p);
        uint net = ipU & mask;
        uint bcast = net | ~mask;

        var hosts = new List<IPAddress>();
        if (p >= 31)
        {
            for (uint a = net; a <= bcast; a++) hosts.Add(FromUInt32(a));
        }
        else
        {
            for (uint a = net + 1; a < bcast; a++) hosts.Add(FromUInt32(a));
        }

        return new HostRange(hosts, hosts.FirstOrDefault() ?? ip, hosts.LastOrDefault() ?? ip, p, truncated);
    }

    // ---------------------------------------------------------------- ARP / MAC

    /// <summary>Windows SendARP ile hedefin MAC adresini öğrenir (ICMP engelli olsa bile çalışır).</summary>
    public static string? GetMacAddress(IPAddress dest, IPAddress? source)
    {
        byte[] mac = new byte[6];
        uint len = (uint)mac.Length;
        uint d = BitConverter.ToUInt32(dest.GetAddressBytes(), 0);
        uint s = source == null ? 0 : BitConverter.ToUInt32(source.GetAddressBytes(), 0);
        int r = SendARP(d, s, mac, ref len);
        if (r != 0 || len == 0) return null;
        return FormatMac(mac.Take((int)len).ToArray());
    }

    public static string? FormatMac(byte[]? bytes)
    {
        if (bytes == null || bytes.Length == 0 || bytes.All(b => b == 0)) return null;
        return string.Join(":", bytes.Select(b => b.ToString("X2")));
    }

    public static byte[]? ParseMac(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac)) return null;
        var hex = new string(mac.Where(Uri.IsHexDigit).ToArray());
        if (hex.Length < 6) return null;
        return Convert.FromHexString(hex.Length % 2 == 0 ? hex : hex[..^1]);
    }

    /// <summary>İlk baytın 2. biti: yerel yönetilen (çoğunlukla rastgele/özel) MAC.</summary>
    public static bool IsLocallyAdministered(string? mac)
    {
        var b = ParseMac(mac);
        return b != null && (b[0] & 0x02) != 0;
    }

    // ---------------------------------------------------------------- Wi-Fi

    private static void FillWifiInfo(List<NicInfo> nics)
    {
        if (!nics.Any(n => n.Interface.NetworkInterfaceType == NetworkInterfaceType.Wireless80211)) return;

        string output;
        try
        {
            var psi = new ProcessStartInfo("netsh", "wlan show interfaces")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = GetOemEncoding(),
            };
            using var p = Process.Start(psi);
            if (p == null) return;
            output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(3000);
        }
        catch { return; }

        var blocks = new List<List<KeyValuePair<string, string>>>();
        var current = new List<KeyValuePair<string, string>>();
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (string.IsNullOrWhiteSpace(line))
            {
                if (current.Count > 0) { blocks.Add(current); current = []; }
                continue;
            }
            int idx = line.IndexOf(':');
            if (idx < 0) continue;
            current.Add(new(line[..idx].Trim(), line[(idx + 1)..].Trim()));
        }
        if (current.Count > 0) blocks.Add(current);

        foreach (var nic in nics.Where(n => n.Interface.NetworkInterfaceType == NetworkInterfaceType.Wireless80211))
        {
            var block = blocks.FirstOrDefault(b => b.Any(kv =>
                kv.Value.Equals(nic.Name, StringComparison.OrdinalIgnoreCase) ||
                kv.Value.Equals(nic.Description, StringComparison.OrdinalIgnoreCase)));
            if (block == null) continue;

            nic.WifiSsid = block.FirstOrDefault(kv => kv.Key.Equals("SSID", StringComparison.OrdinalIgnoreCase)).Value;
            nic.WifiSignal = block.FirstOrDefault(kv => kv.Value.EndsWith('%')).Value;
        }
    }

    private static Encoding GetOemEncoding()
    {
        try { return Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage); }
        catch { return Encoding.UTF8; }
    }
}
