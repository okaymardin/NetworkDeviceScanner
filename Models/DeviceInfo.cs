using System.Net;

namespace NetworkDeviceScanner.Models;

/// <summary>Taramada bulunan bir cihaz.</summary>
public sealed class DeviceInfo
{
    public required IPAddress Ip { get; init; }

    /// <summary>Yalnızca bu bilgisayar için doldurulur.</summary>
    public string? HostName { get; set; }
    public string? DnsName { get; set; }
    public string? NetBiosName { get; set; }
    public string? Workgroup { get; set; }
    public string? MdnsName { get; set; }

    public string? Mac { get; set; }
    public string? Vendor { get; set; }

    public bool RespondsToPing { get; set; }
    public long? RoundTripMs { get; set; }
    public int? Ttl { get; set; }

    public bool IsSelf { get; set; }
    public bool IsGateway { get; set; }

    public SsdpInfo? Ssdp { get; set; }
    public Services.MdnsDeviceInfo? Mdns { get; set; }

    public DateTime FirstSeen { get; } = DateTime.Now;

    /// <summary>
    /// Öncelik: kullanıcının cihaza verdiği ad (mDNS servis adı, UPnP friendlyName),
    /// sonra ağ adları (DNS, NetBIOS, mDNS ana makine adı).
    /// </summary>
    public string? DisplayName =>
        HostName ?? Mdns?.FriendlyName ?? Ssdp?.FriendlyName ?? DnsName ?? NetBiosName ?? MdnsName ?? Dhcp?.BestName;

    /// <summary>DHCP dinleyicisinin bu MAC için yakaladığı bilgiler (varsa).</summary>
    public Services.DhcpClientInfo? Dhcp => Services.DhcpListener.Instance.Get(Mac);

    /// <summary>Model / tür bilgisi (UPnP veya mDNS TXT kayıtlarından).</summary>
    public string? ModelText => Ssdp?.ShortDescription ?? Mdns?.Model;

    public uint SortKey
    {
        get
        {
            var b = Ip.GetAddressBytes();
            return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
        }
    }
}

/// <summary>SSDP (UPnP) keşfinden gelen bilgiler.</summary>
public sealed class SsdpInfo
{
    public List<string> Locations { get; } = [];
    public HashSet<string> SearchTargets { get; } = new(StringComparer.OrdinalIgnoreCase);
    public string? Server { get; set; }
    public string? Usn { get; set; }

    public bool DescriptionLoaded { get; set; }
    public string? FriendlyName { get; set; }
    public string? Manufacturer { get; set; }
    public string? ManufacturerUrl { get; set; }
    public string? ModelName { get; set; }
    public string? ModelNumber { get; set; }
    public string? ModelDescription { get; set; }
    public string? SerialNumber { get; set; }
    public string? DeviceType { get; set; }
    public string? PresentationUrl { get; set; }
    public string? Udn { get; set; }
    public List<string> Services { get; } = [];
    public List<string> SubDevices { get; } = [];

    public string? ShortDescription
    {
        get
        {
            var parts = new[] { Manufacturer, ModelName ?? ModelDescription }
                .Where(s => !string.IsNullOrWhiteSpace(s)).Distinct().ToList();
            return parts.Count > 0 ? string.Join(" ", parts) : null;
        }
    }
}
