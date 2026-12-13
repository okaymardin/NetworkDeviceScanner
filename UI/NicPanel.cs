using System.Diagnostics;
using NetworkDeviceScanner.Models;
using NetworkDeviceScanner.Services;

namespace NetworkDeviceScanner.UI;

/// <summary>Tek bir ağ kartının sekmesi: kart bilgileri + tarama + cihaz listesi.</summary>
public sealed class NicPanel : UserControl
{
    private readonly ListView _list = new();
    private readonly ProgressBar _progress = new();
    private readonly Label _status = new();
    private readonly Button _scanButton = new();
    private readonly ListViewColumnSorter _sorter = new();
    private readonly Dictionary<string, ListViewItem> _rows = [];
    private readonly ContextMenuStrip _menu = new();
    private CancellationTokenSource? _cts;
    private SynchronizationContext? _ui;

    public NicInfo Nic { get; }
    public bool IsScanning => _cts != null;
    public int DeviceCount => _rows.Count;

    public event EventHandler? DeviceCountChanged;
    public event EventHandler? ScanStateChanged;

    public NicPanel(NicInfo nic)
    {
        Nic = nic;
        Dock = DockStyle.Fill;
        Padding = new Padding(6);

        BuildList();
        Controls.Add(_list);           // Fill — en son yerleşir
        Controls.Add(BuildToolbar());  // Top
        Controls.Add(BuildInfo());     // Top (en üstte)
    }

    // ------------------------------------------------------------------ Arayüz

    private GroupBox BuildInfo()
    {
        var box = new GroupBox
        {
            Text = "Ağ kartı bilgileri",
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(8, 4, 8, 6),
        };
        var table = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            ColumnCount = 4,
        };
        table.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        table.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));

        var pairs = new List<(string, string)>
        {
            ("Ad", Nic.Name),
            ("Açıklama", Nic.Description),
            ("Tür", Nic.Interface.NetworkInterfaceType.ToString()),
            ("Hız", Nic.SpeedText),
            ("IPv4 adresi", $"{Nic.Address} /{Nic.PrefixLength}"),
            ("Alt ağ maskesi", Nic.Mask.ToString()),
            ("MAC adresi", string.IsNullOrEmpty(Nic.Mac) ? "—" : Nic.Mac),
            ("Ağ geçidi", Nic.Gateways.Count > 0 ? string.Join(", ", Nic.Gateways) : "—"),
            ("DNS sunucuları", Nic.DnsServers.Count > 0 ? string.Join(", ", Nic.DnsServers) : "—"),
            ("DHCP", Nic.DhcpEnabled
                ? "Etkin" + (Nic.DhcpServers.Count > 0 ? $" ({string.Join(", ", Nic.DhcpServers)})" : "")
                : "Statik IP"),
        };
        if (Nic.WifiSsid != null)
            pairs.Add(("Wi-Fi", $"{Nic.WifiSsid}" + (Nic.WifiSignal != null ? $" — sinyal {Nic.WifiSignal}" : "")));
        if (Nic.DnsSuffix != null) pairs.Add(("DNS soneki", Nic.DnsSuffix));

        var bold = new Font(Font, FontStyle.Bold);
        for (int i = 0; i < pairs.Count; i++)
        {
            var (k, v) = pairs[i];
            int col = i % 2 * 2;
            int row = i / 2;
            table.Controls.Add(new Label { Text = k + ":", Font = bold, AutoSize = true, Margin = new Padding(3, 3, 6, 3) }, col, row);
            table.Controls.Add(new Label { Text = v, AutoSize = true, AutoEllipsis = true, Margin = new Padding(3, 3, 18, 3) }, col + 1, row);
        }
        box.Controls.Add(table);
        return box;
    }

    private Panel BuildToolbar()
    {
        var panel = new Panel { Dock = DockStyle.Top, Height = 42, Padding = new Padding(0, 8, 0, 6) };

        _scanButton.Text = "Tara";
        _scanButton.Width = 110;
        _scanButton.Dock = DockStyle.Left;
        _scanButton.Click += async (_, _) =>
        {
            if (IsScanning) StopScan();
            else await StartScanAsync();
        };

        _progress.Dock = DockStyle.Left;
        _progress.Width = 220;
        _progress.Margin = new Padding(8, 0, 8, 0);

        var spacer1 = new Panel { Dock = DockStyle.Left, Width = 10 };
        var spacer2 = new Panel { Dock = DockStyle.Left, Width = 10 };

        _status.Dock = DockStyle.Fill;
        _status.TextAlign = ContentAlignment.MiddleLeft;
        _status.AutoEllipsis = true;
        _status.Text = "Taramak için 'Tara' düğmesine basın.";

        panel.Controls.Add(_status);
        panel.Controls.Add(spacer2);
        panel.Controls.Add(_progress);
        panel.Controls.Add(spacer1);
        panel.Controls.Add(_scanButton);
        return panel;
    }

    private void BuildList()
    {
        _list.Dock = DockStyle.Fill;
        _list.View = View.Details;
        _list.FullRowSelect = true;
        _list.GridLines = true;
        _list.MultiSelect = false;
        _list.HideSelection = false;
        _list.ListViewItemSorter = _sorter;
        _list.Columns.Add("IP adresi", 120);
        _list.Columns.Add("Ad", 230);
        _list.Columns.Add("MAC adresi", 140);
        _list.Columns.Add("Üretici", 200);
        _list.Columns.Add("Yanıt (ms)", 80, HorizontalAlignment.Right);
        _list.Columns.Add("Not", 300);
        _list.ShowItemToolTips = true;

        _list.ColumnClick += (_, e) =>
        {
            if (_sorter.Column == e.Column)
                _sorter.Order = _sorter.Order == SortOrder.Ascending ? SortOrder.Descending : SortOrder.Ascending;
            else
            {
                _sorter.Column = e.Column;
                _sorter.Order = SortOrder.Ascending;
            }
            _list.Sort();
        };

        // Bir cihazın üzerine tıklanınca detay penceresi açılır.
        _list.MouseClick += (_, e) =>
        {
            if (e.Button != MouseButtons.Left) return;
            if (_list.HitTest(e.Location).Item?.Tag is DeviceInfo d) ShowDetails(d);
        };
        _list.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Enter && SelectedDevice is { } d) ShowDetails(d);
        };

        var details = new ToolStripMenuItem("Detayları göster", null, (_, _) => { if (SelectedDevice is { } d) ShowDetails(d); });
        details.Font = new Font(details.Font, FontStyle.Bold);
        _menu.Items.Add(details);
        _menu.Items.Add(new ToolStripSeparator());
        _menu.Items.Add("IP adresini kopyala", null, (_, _) => Copy(d => d.Ip.ToString()));
        _menu.Items.Add("MAC adresini kopyala", null, (_, _) => Copy(d => d.Mac));
        _menu.Items.Add("Adı kopyala", null, (_, _) => Copy(d => d.DisplayName));
        _menu.Items.Add(new ToolStripSeparator());
        _menu.Items.Add("Tarayıcıda aç (http)", null, (_, _) => Open(d => $"http://{d.Ip}/"));
        _menu.Items.Add("Tarayıcıda aç (https)", null, (_, _) => Open(d => $"https://{d.Ip}/"));
        _menu.Items.Add("Uzak Masaüstü ile bağlan", null, (_, _) => Run("mstsc", d => $"/v:{d.Ip}"));
        _menu.Items.Add("Paylaşımları aç (\\\\IP)", null, (_, _) => Run("explorer.exe", d => $"\\\\{d.Ip}"));
        _menu.Opening += (_, e) => e.Cancel = SelectedDevice == null;
        _list.ContextMenuStrip = _menu;
    }

    private DeviceInfo? SelectedDevice =>
        _list.SelectedItems.Count > 0 ? _list.SelectedItems[0].Tag as DeviceInfo : null;

    private void Copy(Func<DeviceInfo, string?> selector)
    {
        if (SelectedDevice is { } d && selector(d) is { Length: > 0 } text) Clipboard.SetText(text);
    }

    private void Open(Func<DeviceInfo, string> url)
    {
        if (SelectedDevice is { } d) Run(url(d), _ => null);
    }

    private void Run(string file, Func<DeviceInfo, string?> args)
    {
        if (SelectedDevice is not { } d) return;
        try
        {
            Process.Start(new ProcessStartInfo(file, args(d) ?? "") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Açılamadı", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void ShowDetails(DeviceInfo device)
    {
        var form = new DeviceDetailForm(device, Nic);
        form.Show(FindForm());
    }

    // ------------------------------------------------------------------ Tarama

    public async Task StartScanAsync()
    {
        if (_cts != null) return;
        _ui = SynchronizationContext.Current;
        _cts = new CancellationTokenSource();
        var token = _cts.Token;

        _list.Items.Clear();
        _rows.Clear();
        DeviceCountChanged?.Invoke(this, EventArgs.Empty);
        _scanButton.Text = "Durdur";
        _progress.Value = 0;
        ScanStateChanged?.Invoke(this, EventArgs.Empty);

        var scanner = new NetworkScanner();
        scanner.DeviceFound += d => Post(() => AddOrUpdate(d));
        scanner.DeviceUpdated += d => Post(() => AddOrUpdate(d));
        scanner.StatusChanged += s => Post(() => _status.Text = s);
        scanner.ProgressChanged += (done, total) => Post(() =>
        {
            _progress.Maximum = Math.Max(total, 1);
            _progress.Value = Math.Min(done, _progress.Maximum);
        });

        var sw = Stopwatch.StartNew();
        try
        {
            await Task.Run(() => scanner.ScanAsync(Nic, token), token);
            _status.Text = $"Tarama tamamlandı — {_rows.Count} cihaz bulundu ({sw.Elapsed.TotalSeconds:0.0} sn). " +
                           "Detaylar için bir cihazın üzerine tıklayın.";
        }
        catch (OperationCanceledException)
        {
            _status.Text = $"Tarama durduruldu — {_rows.Count} cihaz listelendi.";
        }
        catch (Exception ex)
        {
            _status.Text = "Hata: " + ex.GetBaseException().Message;
        }
        finally
        {
            _cts.Dispose();
            _cts = null;
            _scanButton.Text = "Tekrar tara";
            _progress.Value = _progress.Maximum;
            ScanStateChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    public void StopScan() => _cts?.Cancel();

    /// <summary>DHCP dinleyicisi bir cihaz yakaladığında (UI iş parçacığında) çağrılır.</summary>
    public void ApplyDhcp(DhcpClientInfo info)
    {
        bool matched = false;
        foreach (var item in _rows.Values)
        {
            if (item.Tag is DeviceInfo d && string.Equals(d.Mac, info.Mac, StringComparison.OrdinalIgnoreCase))
            {
                AddOrUpdate(d);
                matched = true;
            }
        }
        if (matched) return;

        // Listede olmayan, bu alt ağdan yeni bağlanan cihaz
        var ipText = info.RequestedIp ?? info.ClientIp;
        if (ipText != null && System.Net.IPAddress.TryParse(ipText, out var ip) &&
            NetworkHelper.IsInSubnet(ip, Nic.Address, Nic.PrefixLength) && !_rows.ContainsKey(ipText) &&
            !ip.Equals(Nic.Address))
        {
            AddOrUpdate(new DeviceInfo
            {
                Ip = ip,
                Mac = info.Mac,
                Vendor = OuiLookup.Lookup(info.Mac),
                IsGateway = Nic.Gateways.Contains(ip),
            });
        }
    }

    private void Post(Action action)
    {
        var ctx = _ui;
        if (ctx == null) return;
        ctx.Post(_ =>
        {
            if (!IsDisposed) action();
        }, null);
    }

    private void AddOrUpdate(DeviceInfo d)
    {
        string key = d.Ip.ToString();
        bool isNew = !_rows.TryGetValue(key, out var item);
        if (isNew)
        {
            item = new ListViewItem(["", "", "", "", "", ""]) { Tag = d, UseItemStyleForSubItems = true };
        }

        item!.SubItems[0].Text = key;
        item.SubItems[1].Text = d.DisplayName ?? "—";
        item.SubItems[2].Text = d.Mac ?? "—";
        item.SubItems[3].Text = d.Vendor ?? "";
        item.SubItems[4].Text = d.RespondsToPing ? (d.RoundTripMs ?? 0).ToString() : "—";

        var notes = new List<string>();
        if (d.IsSelf) notes.Add("Bu bilgisayar");
        if (d.IsGateway) notes.Add("Ağ geçidi");
        if (d.ModelText is { } s && !string.Equals(s, d.DisplayName, StringComparison.OrdinalIgnoreCase)) notes.Add(s);
        if (d.Workgroup != null) notes.Add("Grup: " + d.Workgroup);
        if (d.Dhcp?.OsHint is { } osHint) notes.Add(osHint);
        if (!d.RespondsToPing) notes.Add("Ping'e yanıt vermiyor");
        item.SubItems[5].Text = string.Join(" · ", notes);

        item.ToolTipText = string.Join("\n", new[]
        {
            d.DnsName is { } dn ? "DNS: " + dn : null,
            d.NetBiosName is { } nb ? "NetBIOS: " + nb : null,
            d.Mdns?.FriendlyName is { } mf ? "mDNS cihaz adı: " + mf : null,
            d.MdnsName is { } md ? "mDNS: " + md : null,
            d.Mdns?.ServiceTypes is { Count: > 0 } st ? "Servisler: " + string.Join(", ", st) : null,
            d.Ssdp?.FriendlyName is { } fn ? "UPnP: " + fn : null,
            d.Dhcp?.BestName is { } dh ? "DHCP: " + dh : null,
        }.Where(x => x != null));

        if (d.IsSelf) item.BackColor = Color.FromArgb(225, 238, 255);
        else if (d.IsGateway) item.BackColor = Color.FromArgb(226, 245, 228);

        if (isNew)
        {
            _rows[key] = item;
            _list.Items.Add(item);
            DeviceCountChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) _cts?.Cancel();
        base.Dispose(disposing);
    }
}
