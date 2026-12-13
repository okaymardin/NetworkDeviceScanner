using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Xml.Linq;
using NetworkDeviceScanner.Models;

namespace NetworkDeviceScanner.Services;

/// <summary>SSDP (UPnP) keşfi ve cihaz açıklama XML'inin okunması.</summary>
public static class SsdpDiscovery
{
    public static readonly IPEndPoint MulticastEndPoint = new(IPAddress.Parse("239.255.255.250"), 1900);

    public static async Task<Dictionary<string, SsdpInfo>> DiscoverAsync(
        IPAddress localIp, IPEndPoint target, TimeSpan duration, CancellationToken ct)
    {
        var result = new Dictionary<string, SsdpInfo>();
        using var udp = new UdpClient(new IPEndPoint(localIp, 0));
        try
        {
            udp.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, localIp.GetAddressBytes());
            udp.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 2);
        }
        catch { /* yalnızca multicast için gerekli */ }

        string msg = "M-SEARCH * HTTP/1.1\r\n" +
                     "HOST: 239.255.255.250:1900\r\n" +
                     "MAN: \"ssdp:discover\"\r\n" +
                     "MX: 2\r\n" +
                     "ST: ssdp:all\r\n\r\n";
        byte[] data = Encoding.ASCII.GetBytes(msg);

        try
        {
            await udp.SendAsync(data, target, ct).ConfigureAwait(false);
            await Task.Delay(100, ct).ConfigureAwait(false);
            await udp.SendAsync(data, target, ct).ConfigureAwait(false);
        }
        catch (SocketException) { return result; }

        var end = DateTime.UtcNow + duration;
        while (true)
        {
            var remaining = end - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero) break;
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(remaining);
            UdpReceiveResult res;
            try { res = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { break; }
            catch (SocketException) { continue; }

            string ip = res.RemoteEndPoint.Address.ToString();
            if (!result.TryGetValue(ip, out var info))
                result[ip] = info = new SsdpInfo();
            ParseResponse(Encoding.UTF8.GetString(res.Buffer), info);
        }
        return result;
    }

    private static void ParseResponse(string text, SsdpInfo info)
    {
        foreach (var line in text.Split("\r\n"))
        {
            int idx = line.IndexOf(':');
            if (idx <= 0) continue;
            string key = line[..idx].Trim().ToUpperInvariant();
            string value = line[(idx + 1)..].Trim();
            if (value.Length == 0) continue;
            switch (key)
            {
                case "LOCATION":
                    if (!info.Locations.Contains(value, StringComparer.OrdinalIgnoreCase)) info.Locations.Add(value);
                    break;
                case "SERVER":
                    info.Server ??= value;
                    break;
                case "ST":
                case "NT":
                    info.SearchTargets.Add(value);
                    break;
                case "USN":
                    info.Usn ??= value;
                    break;
            }
        }
    }

    public static void Merge(SsdpInfo target, SsdpInfo source)
    {
        foreach (var l in source.Locations)
            if (!target.Locations.Contains(l, StringComparer.OrdinalIgnoreCase)) target.Locations.Add(l);
        foreach (var s in source.SearchTargets) target.SearchTargets.Add(s);
        target.Server ??= source.Server;
        target.Usn ??= source.Usn;
    }

    /// <summary>LOCATION adresindeki cihaz açıklama XML'ini indirip ayrıştırır.</summary>
    public static async Task LoadDescriptionAsync(SsdpInfo info, HttpClient http, CancellationToken ct)
    {
        if (info.DescriptionLoaded) return;
        foreach (var location in info.Locations)
        {
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(TimeSpan.FromSeconds(4));
                string xml = await http.GetStringAsync(location, cts.Token).ConfigureAwait(false);
                var doc = XDocument.Parse(xml);
                var device = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "device");
                if (device == null) continue;

                string? Get(string name) =>
                    device.Elements().FirstOrDefault(e => e.Name.LocalName == name)?.Value.Trim() is { Length: > 0 } v ? v : null;

                info.FriendlyName = Get("friendlyName");
                info.Manufacturer = Get("manufacturer");
                info.ManufacturerUrl = Get("manufacturerURL");
                info.ModelName = Get("modelName");
                info.ModelNumber = Get("modelNumber");
                info.ModelDescription = Get("modelDescription");
                info.SerialNumber = Get("serialNumber");
                info.DeviceType = Get("deviceType");
                info.PresentationUrl = Get("presentationURL");
                info.Udn = Get("UDN");

                info.Services.Clear();
                info.Services.AddRange(doc.Descendants().Where(e => e.Name.LocalName == "serviceType")
                    .Select(e => e.Value.Trim()).Where(v => v.Length > 0).Distinct());

                info.SubDevices.Clear();
                info.SubDevices.AddRange(device.Descendants().Where(e => e.Name.LocalName == "device")
                    .Select(d => d.Elements().FirstOrDefault(e => e.Name.LocalName == "deviceType")?.Value.Trim())
                    .OfType<string>().Where(v => v.Length > 0).Distinct());

                info.DescriptionLoaded = true;
                return;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch { /* sonraki LOCATION denenir */ }
        }
    }
}
