using System.Net;
using System.Net.NetworkInformation;

namespace NetworkDeviceScanner.Models;

/// <summary>Bilgisayardaki aktif bir ağ kartının özeti.</summary>
public sealed class NicInfo
{
    public required NetworkInterface Interface { get; init; }
    public required IPAddress Address { get; init; }
    public required IPAddress Mask { get; init; }
    public required int PrefixLength { get; init; }

    public List<IPAddress> Gateways { get; init; } = [];
    public List<IPAddress> DnsServers { get; init; } = [];
    public List<IPAddress> DhcpServers { get; init; } = [];
    public List<string> Ipv6Addresses { get; init; } = [];

    public string Mac { get; init; } = "";
    public bool DhcpEnabled { get; init; }
    public int Mtu { get; init; }
    public string? DnsSuffix { get; init; }

    public string? WifiSsid { get; set; }
    public string? WifiSignal { get; set; }

    public string Name => Interface.Name;
    public string Description => Interface.Description;
    public string Id => Interface.Id;

    public string SpeedText
    {
        get
        {
            long s = Interface.Speed;
            if (s <= 0) return "Bilinmiyor";
            if (s >= 1_000_000_000) return $"{s / 1_000_000_000.0:0.##} Gbps";
            if (s >= 1_000_000) return $"{s / 1_000_000.0:0.##} Mbps";
            return $"{s / 1000.0:0.##} Kbps";
        }
    }
}
