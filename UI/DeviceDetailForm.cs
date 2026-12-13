using System.Text;
using NetworkDeviceScanner.Models;
using NetworkDeviceScanner.Services;

namespace NetworkDeviceScanner.UI;

/// <summary>Bir cihaz için toplanabilen tüm bilgileri gruplar halinde gösteren pencere.</summary>
public sealed class DeviceDetailForm : Form
{
    private readonly DeviceInfo _device;
    private readonly NicInfo _nic;
    private readonly ListView _list = new();
    private readonly Label _title = new();
    private readonly Label _status = new();
    private readonly ProgressBar _bar = new();
    private readonly Button _refresh = new();
    private readonly Dictionary<string, ListViewGroup> _groups = [];
    private CancellationTokenSource? _cts;

    public DeviceDetailForm(DeviceInfo device, NicInfo nic)
    {
        _device = device;
        _nic = nic;

        Text = $"Cihaz Detayları — {device.Ip}" + (device.DisplayName is { } n ? $" ({n})" : "");
        Size = new Size(900, 720);
        MinimumSize = new Size(600, 400);
        StartPosition = FormStartPosition.Manual;
        ShowIcon = false;
        KeyPreview = true;

        // Başlık
        _title.Dock = DockStyle.Top;
        _title.Height = 46;
        _title.Padding = new Padding(10, 0, 10, 0);
        _title.TextAlign = ContentAlignment.MiddleLeft;
        _title.Font = new Font(Font.FontFamily, 13f, FontStyle.Bold);
        _title.Text = $"{device.Ip}   {device.DisplayName}";

        // Liste
        _list.Dock = DockStyle.Fill;
        _list.View = View.Details;
        _list.FullRowSelect = true;
        _list.ShowGroups = true;
        _list.HeaderStyle = ColumnHeaderStyle.Nonclickable;
        _list.Columns.Add("Özellik", 280);
        _list.Columns.Add("Değer", 560);
        _list.ShowItemToolTips = true;
        _list.Resize += (_, _) => FitColumns();
        _list.DoubleClick += (_, _) =>
        {
            if (_list.SelectedItems.Count > 0) Clipboard.SetText(_list.SelectedItems[0].SubItems[1].Text);
            _status.Text = "Değer panoya kopyalandı.";
        };
        foreach (var g in DeviceDetailCollector.GroupOrder)
        {
            var group = new ListViewGroup(g, g);
            _groups[g] = group;
            _list.Groups.Add(group);
        }

        // Alt çubuk
        var bottom = new Panel { Dock = DockStyle.Bottom, Height = 46, Padding = new Padding(10, 9, 10, 9) };
        var close = new Button { Text = "Kapat", Width = 90, Dock = DockStyle.Right };
        close.Click += (_, _) => Close();
        var copy = new Button { Text = "Tümünü kopyala", Width = 120, Dock = DockStyle.Right };
        copy.Click += (_, _) => CopyAll();
        _refresh.Text = "Yenile";
        _refresh.Width = 90;
        _refresh.Dock = DockStyle.Right;
        _refresh.Click += async (_, _) => await CollectAsync();
        _bar.Dock = DockStyle.Left;
        _bar.Width = 140;
        _bar.Style = ProgressBarStyle.Marquee;
        _status.Dock = DockStyle.Fill;
        _status.TextAlign = ContentAlignment.MiddleLeft;
        _status.Padding = new Padding(8, 0, 0, 0);
        _status.AutoEllipsis = true;

        bottom.Controls.Add(_status);
        bottom.Controls.Add(_bar);
        bottom.Controls.Add(new Panel { Dock = DockStyle.Right, Width = 6 });
        bottom.Controls.Add(_refresh);
        bottom.Controls.Add(new Panel { Dock = DockStyle.Right, Width = 6 });
        bottom.Controls.Add(copy);
        bottom.Controls.Add(new Panel { Dock = DockStyle.Right, Width = 6 });
        bottom.Controls.Add(close);

        Controls.Add(_list);
        Controls.Add(bottom);
        Controls.Add(_title);

        CancelButton = close;
        KeyDown += (_, e) =>
        {
            if (e.Control && e.KeyCode == Keys.C && _list.SelectedItems.Count > 0)
            {
                var it = _list.SelectedItems[0];
                Clipboard.SetText($"{it.Text}: {it.SubItems[1].Text}");
                e.Handled = true;
            }
        };

        Shown += async (_, _) => await CollectAsync();
        FormClosing += (_, _) => _cts?.Cancel();
    }

    protected override void OnLoad(EventArgs e)
    {
        base.OnLoad(e);
        var area = Owner != null ? Owner.Bounds : Screen.FromPoint(Cursor.Position).WorkingArea;
        var screen = Screen.FromRectangle(area).WorkingArea;
        int x = area.Left + (area.Width - Width) / 2;
        int y = area.Top + (area.Height - Height) / 2;
        Location = new Point(Math.Clamp(x, screen.Left, Math.Max(screen.Left, screen.Right - Width)),
                             Math.Clamp(y, screen.Top, Math.Max(screen.Top, screen.Bottom - Height)));
    }

    private void FitColumns()
    {
        int w = _list.ClientSize.Width - _list.Columns[0].Width - 4;
        if (w > 100) _list.Columns[1].Width = w;
    }

    private async Task CollectAsync()
    {
        _cts?.Cancel();
        var cts = _cts = new CancellationTokenSource();
        _list.Items.Clear();
        _refresh.Enabled = false;
        _bar.Visible = true;
        _status.Text = "Bilgi toplanıyor...";

        var collector = new DeviceDetailCollector(_device, _nic,
            (g, k, v) => Post(() => AddRow(g, k, v)),
            s => Post(() => { if (!cts.IsCancellationRequested) _status.Text = s; }));
        try
        {
            await Task.Run(() => collector.CollectAsync(cts.Token), cts.Token);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            if (!IsDisposed) _status.Text = "Hata: " + ex.GetBaseException().Message;
        }
        finally
        {
            if (!IsDisposed && ReferenceEquals(_cts, cts))
            {
                _refresh.Enabled = true;
                _bar.Visible = false;
                _status.Text = $"Tamamlandı — {_list.Items.Count} bilgi toplandı. (Çift tıklama: değeri kopyalar)";
                _title.Text = $"{_device.Ip}   {_device.DisplayName}";
            }
        }
    }

    private void Post(Action action)
    {
        if (IsDisposed || !IsHandleCreated) return;
        try
        {
            BeginInvoke(() => { if (!IsDisposed) action(); });
        }
        catch (InvalidOperationException) { /* pencere kapandı */ }
    }

    private void AddRow(string group, string key, string value)
    {
        if (!_groups.TryGetValue(group, out var g))
        {
            g = new ListViewGroup(group, group);
            _groups[group] = g;
            _list.Groups.Add(g);
        }
        var item = new ListViewItem([key, value]) { Group = g, ToolTipText = value };
        if (group == DeviceDetailCollector.GGuess) item.Font = new Font(_list.Font, FontStyle.Bold);
        _list.Items.Add(item);
    }

    private void CopyAll()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Cihaz: {_device.Ip} {_device.DisplayName}");
        sb.AppendLine(new string('=', 60));
        foreach (ListViewGroup g in _list.Groups)
        {
            if (g.Items.Count == 0) continue;
            sb.AppendLine();
            sb.AppendLine($"[{g.Header}]");
            foreach (ListViewItem it in g.Items)
                sb.AppendLine($"  {it.Text}: {it.SubItems[1].Text}");
        }
        Clipboard.SetText(sb.ToString());
        _status.Text = "Tüm bilgiler panoya kopyalandı.";
    }
}
