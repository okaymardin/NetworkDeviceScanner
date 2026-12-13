using System.Net;
using System.Runtime.InteropServices;
using NetworkDeviceScanner.Models;

namespace NetworkDeviceScanner.Services;

/// <summary>
/// Tek bir cihaz hakkında toplanabilecek tüm bilgileri paralel olarak toplar.
/// Her bulgu (grup, özellik, değer) olarak geri çağrıyla bildirilir.
/// </summary>
public sealed class DeviceDetailCollector
{
    public const string GGuess = "Tahmini Cihaz Türü / İşletim Sistemi";
    public const string GGeneral = "Genel";
    public const string GSelf = "Bu Bilgisayar";
    public const string GPing = "Erişilebilirlik (Ping)";
    public const string GNames = "İsim Çözümleme (DNS)";
    public const string GNetBios = "NetBIOS";
    public const string GMdns = "mDNS / Bonjour";
    public const string GUpnp = "UPnP / SSDP";
    public const string GSnmp = "SNMP";
    public const string GPorts = "Açık TCP Portları";
    public const string GServices = "Servis Bilgileri (Banner / HTTP / TLS)";
    public const string GNic = "Ağ Kartı";
    public const string GDhcp = "DHCP (cihazın IP isteği)";

    public static readonly string[] GroupOrder =
        [GGuess, GGeneral, GSelf, GPing, GNames, GDhcp, GNetBios, GMdns, GUpnp, GSnmp, GPorts, GServices, GNic];

    private readonly DeviceInfo _d;
    private readonly NicInfo _nic;
    private readonly Action<string, string, string> _add;
    private readonly Action<string> _status;

    private readonly object _lock = new();
    private readonly List<int> _openPorts = [];
    private readonly List<string> _mdnsServices = [];
    private readonly List<string> _mdnsTxt = [];
    private int? _ttl;
    private string? _vendor, _hinfo, _upnpDeviceType, _upnpText, _snmpDescr, _httpText;
    private int _pending;

    public DeviceDetailCollector(DeviceInfo device, NicInfo nic, Action<string, string, string> add, Action<string> status)
    {
        _d = device;
        _nic = nic;
        _add = add;
        _status = status;
    }

    private void Add(string group, string key, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value)) _add(group, key, value);
    }

    public async Task CollectAsync(CancellationToken ct)
    {
        _vendor = _d.Vendor;
        AddGeneral();
        AddDhcp();
        if (_d.IsSelf) { AddSelf(); AddNic(); }

        var jobs = new (string Name, string Group, Func<CancellationToken, Task> Job)[]
        {
            ("Ping", GPing, PingAsync),
            ("DNS", GNames, DnsAsync),
            ("NetBIOS", GNetBios, NetBiosAsync),
            ("mDNS", GMdns, MdnsAsync),
            ("UPnP", GUpnp, UpnpAsync),
            ("SNMP", GSnmp, SnmpAsync),
            ("Port taraması", GPorts, PortsAsync),
            ("Üretici", GGeneral, VendorAsync),
        };
        _pending = jobs.Length;
        _status($"Bilgi toplanıyor — {_pending} işlem sürüyor...");

        await Task.WhenAll(jobs.Select(j => RunJob(j.Name, j.Group, j.Job, ct))).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        AddGuess();
        _status("Tamamlandı.");
    }

    private async Task RunJob(string name, string group, Func<CancellationToken, Task> job, CancellationToken ct)
    {
        try
        {
            await job(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception ex)
        {
            Add(group, "Hata", ex.GetBaseException().Message);
        }
        finally
        {
            int left = Interlocked.Decrement(ref _pending);
            if (!ct.IsCancellationRequested)
                _status(left > 0 ? $"{name} tamamlandı — {left} işlem sürüyor..." : "Sonuçlar değerlendiriliyor...");
        }
    }

    // ----------------------------------------------------------------- Genel

    private void AddGeneral()
    {
        Add(GGeneral, "IP adresi", _d.Ip.ToString());
        Add(GGeneral, "Görünen ad", _d.DisplayName ?? "(bilinmiyor)");
        Add(GGeneral, "MAC adresi", _d.Mac ?? "(alınamadı)");
        Add(GGeneral, "Üretici (MAC/OUI)", _d.Vendor ?? "(IEEE kaydında yok)");
        if (_d.Mac != null)
            Add(GGeneral, "MAC türü", NetworkHelper.IsLocallyAdministered(_d.Mac)
                ? "Yerel yönetilen — rastgele/özel MAC (modern telefon, tablet ve dizüstülerde yaygın)"
                : "Evrensel — üreticiye atanmış gerçek donanım adresi");

        var roles = new List<string>();
        if (_d.IsSelf) roles.Add("Bu bilgisayar");
        if (_d.IsGateway) roles.Add("Varsayılan ağ geçidi (router / modem)");
        if (_nic.DnsServers.Contains(_d.Ip)) roles.Add("DNS sunucusu");
        if (_nic.DhcpServers.Contains(_d.Ip)) roles.Add("DHCP sunucusu");
        if (roles.Count > 0) Add(GGeneral, "Ağdaki rolü", string.Join(", ", roles));

        Add(GGeneral, "Taramada ping yanıtı", _d.RespondsToPing
            ? $"Evet ({_d.RoundTripMs} ms)" : "Hayır (yalnızca ARP ile tespit edildi)");
        Add(GGeneral, "Bağlı ağ kartı", $"{_nic.Name} — {_nic.Address}/{_nic.PrefixLength}");
        Add(GGeneral, "İlk görülme", _d.FirstSeen.ToString("dd.MM.yyyy HH:mm:ss"));
    }

    private void AddDhcp()
    {
        if (_d.IsSelf) return;
        var l = DhcpListener.Instance;
        if (_d.Dhcp is not { } c)
        {
            Add(GDhcp, "Durum", l.IsRunning
                ? "Henüz yakalanmadı — cihaz ağa yeniden bağlandığında (ör. Wi-Fi kapatılıp açılınca) adı burada görünür"
                : $"DHCP dinleyici kapalı ({l.Error})");
            return;
        }
        Add(GDhcp, "Cihaz adı (seçenek 12)", c.HostName);
        Add(GDhcp, "Tam alan adı (seçenek 81)", c.Fqdn);
        Add(GDhcp, "Üretici sınıfı (seçenek 60)", c.VendorClass);
        Add(GDhcp, "İşletim sistemi tahmini", c.OsHint);
        Add(GDhcp, "İstenen IP", c.RequestedIp ?? c.ClientIp);
        Add(GDhcp, "Son mesaj", $"{c.MessageType} — {c.LastSeen:dd.MM.yyyy HH:mm:ss} (toplam {c.Count} istek)");
        Add(GDhcp, "Parametre listesi (parmak izi)", c.ParameterList);
    }

    private void AddSelf()
    {
        Add(GSelf, "Bilgisayar adı", Environment.MachineName);
        Add(GSelf, "Etki alanı / çalışma grubu", Environment.UserDomainName);
        Add(GSelf, "Oturum açan kullanıcı", Environment.UserName);
        Add(GSelf, "İşletim sistemi", RuntimeInformation.OSDescription);
        Add(GSelf, "Mimari", RuntimeInformation.OSArchitecture.ToString());
        Add(GSelf, "İşlemci çekirdek sayısı", Environment.ProcessorCount.ToString());
        var up = TimeSpan.FromMilliseconds(Environment.TickCount64);
        Add(GSelf, "Açık kalma süresi", $"{(int)up.TotalDays} gün {up.Hours:00}:{up.Minutes:00}");
    }

    private void AddNic()
    {
        Add(GNic, "Ad", _nic.Name);
        Add(GNic, "Açıklama", _nic.Description);
        Add(GNic, "Tür", _nic.Interface.NetworkInterfaceType.ToString());
        Add(GNic, "Hız", _nic.SpeedText);
        Add(GNic, "MAC", _nic.Mac);
        Add(GNic, "IPv4 / Maske", $"{_nic.Address} / {_nic.Mask} (/{_nic.PrefixLength})");
        Add(GNic, "IPv6", string.Join(", ", _nic.Ipv6Addresses));
        Add(GNic, "Ağ geçidi", string.Join(", ", _nic.Gateways));
        Add(GNic, "DNS sunucuları", string.Join(", ", _nic.DnsServers));
        Add(GNic, "DHCP", _nic.DhcpEnabled ? $"Etkin ({string.Join(", ", _nic.DhcpServers)})" : "Statik IP");
        Add(GNic, "DNS soneki", _nic.DnsSuffix);
        Add(GNic, "MTU", _nic.Mtu > 0 ? _nic.Mtu.ToString() : null);
        Add(GNic, "Wi-Fi SSID", _nic.WifiSsid);
        Add(GNic, "Wi-Fi sinyal", _nic.WifiSignal);
    }

    // ----------------------------------------------------------------- Ping

    private async Task PingAsync(CancellationToken ct)
    {
        var times = new List<long>();
        int lost = 0;
        const int count = 4;
        for (int i = 0; i < count; i++)
        {
            var r = await NetworkScanner.PingAsync(_d.Ip, 1000, ct).ConfigureAwait(false);
            if (r != null)
            {
                times.Add(r.RoundtripTime);
                _ttl ??= r.Options?.Ttl;
            }
            else lost++;
            await Task.Delay(250, ct).ConfigureAwait(false);
        }
        _ttl ??= _d.Ttl;

        if (times.Count == 0)
        {
            Add(GPing, "Durum", "ICMP (ping) yanıtı yok — güvenlik duvarı engelliyor olabilir");
            return;
        }
        Add(GPing, "Durum", "Yanıt veriyor");
        Add(GPing, "Gecikme (min / ort / maks)", $"{times.Min()} / {times.Average():0.#} / {times.Max()} ms");
        Add(GPing, "Paket kaybı", $"{lost}/{count} (%{lost * 100 / count})");
        if (_ttl is { } ttl)
        {
            Add(GPing, "TTL", ttl.ToString());
            Add(GPing, "TTL'ye göre işletim sistemi tahmini", TtlGuess(ttl));
        }
    }

    private static string TtlGuess(int ttl) => ttl switch
    {
        <= 64 => "Linux / Unix tabanlı (Android, iOS, macOS, Linux, gömülü/IoT cihaz)",
        <= 128 => "Windows",
        _ => "Ağ donanımı (router, switch), yazıcı veya Solaris/AIX",
    };

    // ----------------------------------------------------------------- DNS

    private async Task DnsAsync(CancellationToken ct)
    {
        try
        {
            var entry = await Dns.GetHostEntryAsync(_d.Ip).WaitAsync(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
            if (entry.HostName == _d.Ip.ToString())
            {
                Add(GNames, "Ters DNS (PTR)", "Kayıt yok");
                return;
            }
            Add(GNames, "Ters DNS adı", entry.HostName);
            if (entry.Aliases.Length > 0) Add(GNames, "Diğer adlar", string.Join(", ", entry.Aliases));

            try
            {
                var forward = await Dns.GetHostAddressesAsync(entry.HostName, ct)
                    .WaitAsync(TimeSpan.FromSeconds(4), ct).ConfigureAwait(false);
                Add(GNames, "İleri çözümleme", string.Join(", ", forward.Select(a => a.ToString())));
                Add(GNames, "İleri/ters tutarlılığı", forward.Contains(_d.Ip) ? "Tutarlı" : "Uyuşmuyor");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch { /* yoksay */ }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch
        {
            Add(GNames, "Ters DNS (PTR)", "Çözümlenemedi");
        }
    }

    // ----------------------------------------------------------------- NetBIOS

    private async Task NetBiosAsync(CancellationToken ct)
    {
        var nb = await NetBiosResolver.QueryAsync(_d.Ip, 2000, ct).ConfigureAwait(false);
        if (nb == null)
        {
            Add(GNetBios, "Durum", "Yanıt yok (NetBIOS kapalı veya Windows dışı cihaz)");
            return;
        }
        Add(GNetBios, "Bilgisayar adı", nb.ComputerName);
        Add(GNetBios, "Çalışma grubu / etki alanı", nb.Workgroup);
        Add(GNetBios, "Oturum açan kullanıcı", nb.UserName);
        Add(GNetBios, "MAC (NetBIOS)", nb.Mac);
        foreach (var n in nb.Names)
            Add(GNetBios, $"{n.Name} <{n.Suffix:X2}>", $"{(n.IsGroup ? "GRUP" : "BENZERSİZ")} — {n.Description}");
    }

    // ----------------------------------------------------------------- mDNS

    private async Task MdnsAsync(CancellationToken ct)
    {
        var all = await MdnsDiscovery.DiscoverAsync(_nic.Address, [_d.Ip], ct).ConfigureAwait(false);
        if (!all.TryGetValue(_d.Ip.ToString(), out var info))
        {
            Add(GMdns, "Durum", "Yanıt yok (cihaz mDNS / Bonjour ile kendini duyurmuyor)");
            return;
        }
        _d.Mdns = info;
        _d.MdnsName ??= info.HostName;

        Add(GMdns, "Cihaz adı (yayınlanan)", info.FriendlyName);
        Add(GMdns, "Ana makine adı (.local)", info.HostName);
        Add(GMdns, "Model", info.Model);

        if (info.HostName != null)
        {
            var hostRecords = await MdnsClient.QueryAsync(_d.Ip, info.HostName + ".", MdnsClient.TypeAny, 1500, ct).ConfigureAwait(false);
            if (hostRecords.FirstOrDefault(r => r.Type == 13) is { } hinfo)
            {
                _hinfo = hinfo.Data;
                Add(GMdns, "Donanım bilgisi (HINFO)", hinfo.Data);
            }
        }

        if (info.ServiceTypes.Count > 0)
        {
            lock (_lock) _mdnsServices.AddRange(info.ServiceTypes);
            Add(GMdns, "Yayınlanan servis türleri", string.Join(", ", info.ServiceTypes));
        }

        foreach (var inst in info.Instances)
        {
            Add(GMdns, $"Servis: {inst.ServiceType}", inst.Name + (inst.Target != null ? $"  →  {inst.Target}" : ""));
            if (!string.IsNullOrWhiteSpace(inst.Txt))
            {
                lock (_lock) _mdnsTxt.Add(inst.Txt);
                Add(GMdns, "   TXT", inst.Txt.Length > 400 ? inst.Txt[..400] + "…" : inst.Txt);
            }
        }
    }

    // ----------------------------------------------------------------- UPnP

    private async Task UpnpAsync(CancellationToken ct)
    {
        var info = _d.Ssdp;
        try
        {
            var direct = await SsdpDiscovery.DiscoverAsync(_nic.Address, new IPEndPoint(_d.Ip, 1900),
                TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
            if (direct.TryGetValue(_d.Ip.ToString(), out var di))
            {
                if (info == null) info = di;
                else SsdpDiscovery.Merge(info, di);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { /* yoksay */ }

        if (info == null)
        {
            Add(GUpnp, "Durum", "Yanıt yok (UPnP/SSDP desteklemiyor veya kapalı)");
            return;
        }
        _d.Ssdp ??= info;

        await SsdpDiscovery.LoadDescriptionAsync(info, NetworkScanner.Http, ct).ConfigureAwait(false);

        Add(GUpnp, "Cihaz adı (friendlyName)", info.FriendlyName);
        Add(GUpnp, "Üretici", info.Manufacturer);
        Add(GUpnp, "Üretici web", info.ManufacturerUrl);
        Add(GUpnp, "Model adı", info.ModelName);
        Add(GUpnp, "Model numarası", info.ModelNumber);
        Add(GUpnp, "Model açıklaması", info.ModelDescription);
        Add(GUpnp, "Seri numarası", info.SerialNumber);
        Add(GUpnp, "Cihaz türü", info.DeviceType);
        Add(GUpnp, "Yönetim sayfası", info.PresentationUrl);
        Add(GUpnp, "UDN", info.Udn);
        Add(GUpnp, "SSDP sunucu bilgisi", info.Server);
        foreach (var l in info.Locations) Add(GUpnp, "Açıklama XML adresi", l);
        foreach (var st in info.SearchTargets.Where(s => !s.StartsWith("uuid:", StringComparison.OrdinalIgnoreCase)))
            Add(GUpnp, "Bildirilen tür (ST)", st);
        foreach (var sd in info.SubDevices) Add(GUpnp, "Alt cihaz", sd);
        foreach (var s in info.Services) Add(GUpnp, "Servis", s);

        _upnpDeviceType = string.Join(" ", new[] { info.DeviceType }.Concat(info.SubDevices).Concat(info.SearchTargets));
        _upnpText = string.Join(" ", info.FriendlyName, info.Manufacturer, info.ModelName, info.ModelDescription, info.Server);
    }

    // ----------------------------------------------------------------- SNMP

    private async Task SnmpAsync(CancellationToken ct)
    {
        var res = await SnmpClient.GetAsync(_d.Ip, "public", SnmpClient.SystemOids.Select(o => o.Oid), 2000, ct)
            .ConfigureAwait(false);
        if (res == null || res.Count == 0)
        {
            Add(GSnmp, "Durum", "Yanıt yok (SNMP kapalı veya 'public' topluluğu kabul edilmiyor)");
            return;
        }
        foreach (var (oid, value) in res)
        {
            var name = SnmpClient.SystemOids.FirstOrDefault(o => o.Oid == oid).Name ?? oid;
            Add(GSnmp, name, value);
            if (oid == "1.3.6.1.2.1.1.1.0") _snmpDescr = value;
        }
    }

    // ----------------------------------------------------------------- Portlar

    private async Task PortsAsync(CancellationToken ct)
    {
        var ports = ServiceProbe.CommonPorts;
        var results = await Task.WhenAll(ports.Select(async p =>
            (Port: p, Ms: await ServiceProbe.TryConnectAsync(_d.Ip, p.Port, 1200, ct).ConfigureAwait(false))))
            .ConfigureAwait(false);

        var open = results.Where(r => r.Ms >= 0).OrderBy(r => r.Port.Port).ToList();
        lock (_lock) _openPorts.AddRange(open.Select(o => o.Port.Port));

        if (open.Count == 0)
        {
            Add(GPorts, "Sonuç", $"{ports.Length} yaygın port denendi, açık port bulunamadı");
            return;
        }
        foreach (var (port, ms) in open)
            Add(GPorts, $"{port.Port}/tcp", $"{port.Name} — açık ({ms} ms)");
        Add(GPorts, "Özet", $"{ports.Length} yaygın port denendi, {open.Count} tanesi açık");

        var probes = new List<Task>();
        foreach (var (port, _) in open)
        {
            int p = port.Port;
            if (ServiceProbe.HttpPorts.Contains(p)) probes.Add(HttpAsync(p, false, ct));
            else if (ServiceProbe.HttpsPorts.Contains(p)) probes.Add(HttpAsync(p, true, ct));
            else if (ServiceProbe.BannerPorts.Contains(p)) probes.Add(BannerAsync(p, port.Name, ct));
        }
        await Task.WhenAll(probes).ConfigureAwait(false);
    }

    private async Task HttpAsync(int port, bool tls, CancellationToken ct)
    {
        var rows = await ServiceProbe.HttpProbeAsync(_d.Ip, port, tls, ct).ConfigureAwait(false);
        string prefix = $"{port}/{(tls ? "https" : "http")}";
        foreach (var (k, v) in rows)
        {
            Add(GServices, $"{prefix} · {k}", v);
            if (k is "Sunucu (Server)" or "Sayfa başlığı" or "Kimlik doğrulama (realm)")
                lock (_lock) _httpText += " " + v;
        }
    }

    private async Task BannerAsync(int port, string name, CancellationToken ct)
    {
        var banner = await ServiceProbe.GrabBannerAsync(_d.Ip, port, ct).ConfigureAwait(false);
        if (banner != null)
        {
            Add(GServices, $"{port}/tcp · {name} banner", banner);
            lock (_lock) _httpText += " " + banner;
        }
    }

    // ----------------------------------------------------------------- Üretici

    private async Task VendorAsync(CancellationToken ct)
    {
        var mac = _d.Mac;
        if (mac == null && !_d.IsSelf)
        {
            mac = await Task.Run(() => NetworkHelper.GetMacAddress(_d.Ip, _nic.Address), ct).ConfigureAwait(false);
            if (mac != null)
            {
                _d.Mac = mac;
                Add(GGeneral, "MAC adresi (ARP tekrar)", mac);
            }
        }
        if (mac == null || NetworkHelper.IsLocallyAdministered(mac)) return;

        if (_d.Vendor == null && OuiLookup.Lookup(mac) is { } offline)
        {
            _d.Vendor = _vendor = offline;
            Add(GGeneral, "Üretici (IEEE kaydı)", offline);
            return;
        }
        if (_d.Vendor != null) return;

        var online = await OuiLookup.LookupOnlineAsync(mac, ct).ConfigureAwait(false);
        if (online != null)
        {
            Add(GGeneral, "Üretici (çevrimiçi OUI sorgusu)", online);
            _vendor ??= online;
            _d.Vendor ??= online;
        }
    }

    // ----------------------------------------------------------------- Tahmin

    private void AddGuess()
    {
        List<int> ports;
        string mdns, txt;
        lock (_lock)
        {
            ports = [.. _openPorts];
            mdns = string.Join(" ", _mdnsServices).ToLowerInvariant();
            txt = string.Join(" ", _mdnsTxt);
        }
        bool Has(int p) => ports.Contains(p);
        bool Text(string haystack, params string[] needles) =>
            needles.Any(n => haystack.Contains(n, StringComparison.OrdinalIgnoreCase));

        string vendor = _vendor ?? "";
        string upnpType = _upnpDeviceType ?? "";
        string all = string.Join(" ", vendor, _upnpText, _snmpDescr, _httpText, txt, _hinfo, _d.DisplayName, _d.ModelText);

        var types = new List<string>();
        var os = new List<string>();

        if (_d.IsSelf) types.Add("Bu bilgisayar");
        if (_d.IsGateway || Text(upnpType, "InternetGatewayDevice", "WANDevice")) types.Add("Router / modem / ağ geçidi");
        if (Text(upnpType, "MediaRenderer") || Text(mdns, "_androidtvremote", "_spotify-connect") && Text(all, " TV", "TV ") || Text(all, "Smart TV", "SmartTV", "webOS", "Tizen", "BRAVIA", "Android TV"))
            types.Add("Akıllı TV / medya oynatıcı");
        if (Text(upnpType, "MediaServer")) types.Add("Medya sunucusu (DLNA)");
        if (Has(9100) || Has(631) || Has(515) || Text(upnpType, "Printer") || Text(mdns, "_ipp", "_printer", "_pdl-datastream") ||
            Text(vendor, "Brother", "Canon", "Epson", "Lexmark"))
            types.Add("Yazıcı / çok fonksiyonlu cihaz");
        if (Has(62078) || Text(mdns, "_apple-mobdev", "_companion-link") || Text(all, "iPhone", "iPad"))
            types.Add("Apple iPhone / iPad");
        if (Has(8008) || Has(8009) || Text(mdns, "_googlecast") || Text(all, "Chromecast"))
            types.Add("Google Cast cihazı (Chromecast / Android TV / Nest)");
        if (Has(7000) || Text(mdns, "_airplay", "_raop")) types.Add("AirPlay alıcısı (Apple TV / Mac / hoparlör)");
        if (Text(mdns, "_hap")) types.Add("HomeKit akıllı ev aksesuarı");
        if (Has(554) || Has(8554) || Has(37777) || Text(vendor, "Hikvision", "Dahua") || Text(all, "IPCAM", "IP Camera", "NVR", "DVR"))
            types.Add("IP kamera / NVR / DVR");
        if (Text(vendor, "Synology", "QNAP") || Text(all, "DiskStation", "NAS")) types.Add("NAS (ağ depolama)");
        if (Has(32400)) types.Add("Plex medya sunucusu");
        if (Has(8060) || Text(vendor, "Roku")) types.Add("Roku medya oynatıcı");
        if (Text(vendor, "Sonos")) types.Add("Sonos hoparlör");
        if (Text(vendor, "Philips Lighting", "Signify")) types.Add("Akıllı aydınlatma köprüsü (Hue)");
        if (Text(vendor, "Amazon")) types.Add("Amazon cihazı (Echo / Fire TV / Kindle)");
        if (Text(vendor, "Nintendo", "PlayStation", "Sony Interactive")) types.Add("Oyun konsolu");
        if (Text(vendor, "Espressif", "Tuya", "Shelly", "Beijing Xiaomi Electronics")) types.Add("IoT / akıllı ev cihazı");
        if (Text(vendor, "Apple")) types.Add("Apple cihazı");
        if (Text(vendor, "Raspberry")) types.Add("Raspberry Pi");
        if (Text(vendor, "Sanal")) types.Add("Sanal makine");
        if (Text(vendor, "Ubiquiti", "MikroTik", "Routerboard", "Cisco", "MERCUSYS", "Tenda", "D-Link", "Keenetic", "Aruba", "Juniper", "Fortinet", "Zyxel", "TP-Link", "Netgear", "AVM"))
            types.Add("Ağ cihazı (router / erişim noktası / switch)");
        if (Has(3389) || (Has(135) && Has(445)) || Has(5357) || Has(5985))
            types.Add("Windows bilgisayar");
        if (Has(548) || Text(mdns, "_afpovertcp", "_device-info") && Text(txt, "model=Mac"))
            types.Add("Mac bilgisayar");
        if (Has(5555)) types.Add("Android cihaz (ADB açık)");
        if (Has(2375)) types.Add("Docker sunucusu");
        if (_d.Mac != null && NetworkHelper.IsLocallyAdministered(_d.Mac) && types.Count == 0)
            types.Add("Büyük olasılıkla akıllı telefon / tablet (rastgele MAC kullanıyor)");

        // İşletim sistemi
        if (_d.IsSelf) os.Add(RuntimeInformation.OSDescription);
        if (_d.Dhcp?.OsHint is { } dhcpOs) os.Add(dhcpOs);
        if (Text(all, "Windows") || Has(3389) || (Has(135) && Has(445))) os.Add("Windows");
        if (Has(62078) || Text(all, "iPhone", "iPad", "iOS")) os.Add("iOS / iPadOS");
        if (Text(all, "Mac OS", "macOS", "Darwin") || Text(txt, "model=Mac")) os.Add("macOS");
        if (Text(all, "Android") || Has(5555)) os.Add("Android");
        if (Text(all, "Linux", "Ubuntu", "Debian", "OpenWrt", "DD-WRT", "Raspbian", "Synology", "DSM")) os.Add("Linux");
        if (Text(all, "RouterOS")) os.Add("MikroTik RouterOS");
        if (Text(all, "Cisco IOS")) os.Add("Cisco IOS");
        if (os.Count == 0 && _ttl is { } ttl) os.Add(TtlGuess(ttl) + " (TTL tahmini)");

        Add(GGuess, "Olası cihaz türü", types.Count > 0 ? string.Join(" · ", types.Distinct()) : "Belirlenemedi");
        Add(GGuess, "Olası işletim sistemi", os.Count > 0 ? string.Join(" · ", os.Distinct()) : "Belirlenemedi");
        if (_snmpDescr != null) Add(GGuess, "SNMP sistem açıklaması", _snmpDescr);
        Add(GGuess, "Not", "Tahminler açık portlar, TTL, MAC üreticisi, mDNS/UPnP/HTTP yanıtlarına göre yapılır; kesin değildir.");
    }
}
