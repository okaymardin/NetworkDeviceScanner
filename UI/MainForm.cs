using System.Net.NetworkInformation;
using NetworkDeviceScanner.Services;

namespace NetworkDeviceScanner.UI;

public sealed class MainForm : Form
{
    private readonly TabControl _tabs = new();
    private readonly ToolStripStatusLabel _statusLabel = new();
    private readonly ToolStripStatusLabel _dhcpLabel = new();
    private readonly ToolStripButton _refreshNics = new("Kartları yenile");
    private readonly ToolStripButton _scanSelected = new("Seçili kartı tara");
    private readonly ToolStripButton _scanAll = new("Tümünü tara");
    private readonly ToolStripButton _stop = new("Durdur");

    public MainForm()
    {
        Text = "Ağ Cihaz Tarayıcı";
        Size = new Size(1200, 760);
        MinimumSize = new Size(800, 500);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 9f);

        var tool = new ToolStrip { GripStyle = ToolStripGripStyle.Hidden, Padding = new Padding(6, 2, 6, 2) };
        foreach (var b in new[] { _refreshNics, _scanSelected, _scanAll, _stop })
            b.DisplayStyle = ToolStripItemDisplayStyle.Text;
        _scanSelected.Font = new Font(Font, FontStyle.Bold);
        tool.Items.AddRange([_refreshNics, new ToolStripSeparator(), _scanSelected, _scanAll, _stop,
            new ToolStripSeparator(),
            new ToolStripLabel("İpucu: bir cihazın üzerine tıklayınca tüm detayları açılır.") { ForeColor = SystemColors.GrayText }]);

        _refreshNics.Click += async (_, _) => await LoadInterfacesAsync(autoScan: true);
        _scanSelected.Click += async (_, _) =>
        {
            if (_tabs.SelectedTab?.Controls.OfType<NicPanel>().FirstOrDefault() is { } p) await p.StartScanAsync();
        };
        _scanAll.Click += async (_, _) => await Task.WhenAll(Panels.Select(p => p.StartScanAsync()));
        _stop.Click += (_, _) => { foreach (var p in Panels) p.StopScan(); };

        _tabs.Dock = DockStyle.Fill;
        _tabs.ShowToolTips = true;
        _tabs.Padding = new Point(12, 5);

        var status = new StatusStrip();
        _statusLabel.Spring = true;
        _statusLabel.TextAlign = ContentAlignment.MiddleLeft;
        _dhcpLabel.ToolTipText = "Ağa bağlanan cihazların IP isteklerinden (DHCP) adlarını yakalar. " +
                                 "Ad, cihaz yeniden bağlandığında (ör. Wi-Fi kapatılıp açıldığında) görünür.";
        status.ShowItemToolTips = true;
        status.Items.Add(_statusLabel);
        status.Items.Add(_dhcpLabel);

        Controls.Add(_tabs);
        Controls.Add(tool);
        Controls.Add(status);

        Load += async (_, _) =>
        {
            StartDhcpListener();
            await LoadInterfacesAsync(autoScan: true);
        };
        NetworkChange.NetworkAddressChanged += OnNetworkChanged;
        FormClosed += (_, _) =>
        {
            NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
            DhcpListener.Instance.ClientSeen -= OnDhcpClientSeen;
            DhcpListener.Instance.Dispose();
        };
    }

    private void StartDhcpListener()
    {
        var l = DhcpListener.Instance;
        l.ClientSeen += OnDhcpClientSeen;
        l.Start();
        UpdateDhcpLabel();
    }

    private void UpdateDhcpLabel()
    {
        var l = DhcpListener.Instance;
        _dhcpLabel.Text = l.IsRunning
            ? $"DHCP dinleyici: aktif · {l.NamedCount} ad yakalandı"
            : $"DHCP dinleyici: kapalı ({l.Error})";
        _dhcpLabel.ForeColor = l.IsRunning ? SystemColors.ControlText : Color.Firebrick;
    }

    private void OnDhcpClientSeen(DhcpClientInfo info)
    {
        if (IsDisposed || !IsHandleCreated) return;
        try
        {
            BeginInvoke(() =>
            {
                foreach (var p in Panels) p.ApplyDhcp(info);
                UpdateDhcpLabel();
            });
        }
        catch (InvalidOperationException) { /* form kapanıyor */ }
    }

    private IEnumerable<NicPanel> Panels =>
        _tabs.TabPages.Cast<TabPage>().SelectMany(t => t.Controls.OfType<NicPanel>()).ToList();

    private void OnNetworkChanged(object? sender, EventArgs e)
    {
        if (IsDisposed || !IsHandleCreated) return;
        BeginInvoke(() => _statusLabel.Text =
            "Ağ yapılandırması değişti — güncel kartları görmek için 'Kartları yenile' düğmesine basın.");
    }

    private async Task LoadInterfacesAsync(bool autoScan)
    {
        _refreshNics.Enabled = false;
        _statusLabel.Text = "Ağ kartları okunuyor...";

        foreach (var p in Panels) p.StopScan();
        foreach (TabPage t in _tabs.TabPages) t.Dispose();
        _tabs.TabPages.Clear();

        var nics = await Task.Run(NetworkHelper.GetActiveInterfaces);

        if (nics.Count == 0)
        {
            var page = new TabPage("Ağ kartı yok");
            page.Controls.Add(new Label
            {
                Text = "IPv4 adresine sahip aktif (bağlı) bir ağ kartı bulunamadı.",
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleCenter,
            });
            _tabs.TabPages.Add(page);
            _statusLabel.Text = "Aktif ağ kartı bulunamadı.";
            _refreshNics.Enabled = true;
            UpdateButtons();
            return;
        }

        foreach (var nic in nics)
        {
            var page = new TabPage(nic.Name) { ToolTipText = $"{nic.Description}\n{nic.Address}/{nic.PrefixLength}" };
            var panel = new NicPanel(nic);
            panel.DeviceCountChanged += (_, _) => page.Text = $"{nic.Name}  ({panel.DeviceCount})";
            panel.ScanStateChanged += (_, _) => UpdateButtons();
            page.Controls.Add(panel);
            _tabs.TabPages.Add(page);
        }

        _statusLabel.Text = $"{nics.Count} aktif ağ kartı bulundu.";
        _refreshNics.Enabled = true;
        UpdateButtons();

        if (autoScan)
            await Task.WhenAll(Panels.Select(p => p.StartScanAsync()));
    }

    private void UpdateButtons()
    {
        var panels = Panels.ToList();
        bool any = panels.Any(p => p.IsScanning);
        _stop.Enabled = any;
        _scanAll.Enabled = panels.Any(p => !p.IsScanning);
        _scanSelected.Enabled = panels.Count > 0;
        if (panels.Count > 0)
            _statusLabel.Text = any
                ? $"Taranıyor... ({panels.Count(p => p.IsScanning)} kart)"
                : $"{panels.Count} aktif ağ kartı · toplam {panels.Sum(p => p.DeviceCount)} cihaz";
    }
}
