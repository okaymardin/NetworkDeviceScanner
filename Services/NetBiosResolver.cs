using System.Net;
using System.Net.Sockets;
using System.Text;

namespace NetworkDeviceScanner.Services;

public sealed record NetBiosName(string Name, byte Suffix, bool IsGroup)
{
    public string Description => (Suffix, IsGroup) switch
    {
        (0x00, false) => "İş istasyonu servisi (bilgisayar adı)",
        (0x00, true) => "Çalışma grubu / etki alanı adı",
        (0x01, _) => "Ana tarayıcı (Master Browser)",
        (0x03, _) => "Messenger servisi (bilgisayar / oturum açan kullanıcı)",
        (0x06, _) => "RAS sunucu servisi",
        (0x1B, _) => "Etki alanı ana tarayıcısı",
        (0x1C, true) => "Etki alanı denetleyicileri",
        (0x1D, _) => "Yerel ana tarayıcı",
        (0x1E, true) => "Tarayıcı seçim servisi",
        (0x1F, _) => "NetDDE servisi",
        (0x20, _) => "Dosya sunucusu servisi (paylaşım açık)",
        (0x21, _) => "RAS istemci servisi",
        (0xBE, _) => "Network Monitor ajanı",
        (0xBF, _) => "Network Monitor uygulaması",
        _ => "Bilinmeyen servis",
    };
}

public sealed record NetBiosResult(string? ComputerName, string? Workgroup, string? UserName, string? Mac, List<NetBiosName> Names);

/// <summary>NetBIOS Node Status (NBSTAT) sorgusu — UDP 137.</summary>
public static class NetBiosResolver
{
    public static async Task<NetBiosResult?> QueryAsync(IPAddress ip, int timeoutMs, CancellationToken ct)
    {
        byte[] request = BuildRequest();
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        try
        {
            await udp.SendAsync(request, new IPEndPoint(ip, 137), ct).ConfigureAwait(false);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);
            var res = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
            return Parse(res.Buffer);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (SocketException) { return null; }
    }

    private static byte[] BuildRequest()
    {
        var p = new List<byte>
        {
            (byte)Random.Shared.Next(256), (byte)Random.Shared.Next(256), // Transaction ID
            0x00, 0x00, // Flags
            0x00, 0x01, // Questions
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x20,       // Ad uzunluğu (32)
        };
        // "*" + 15 adet 0x00 -> first-level encoding
        var name = new byte[16];
        name[0] = (byte)'*';
        foreach (var b in name)
        {
            p.Add((byte)('A' + (b >> 4)));
            p.Add((byte)('A' + (b & 0x0F)));
        }
        p.Add(0x00);
        p.AddRange([0x00, 0x21, 0x00, 0x01]); // NBSTAT, IN
        return p.ToArray();
    }

    private static NetBiosResult? Parse(byte[] buf)
    {
        // 12 başlık + 34 ad + 2 tip + 2 sınıf + 4 TTL + 2 rdlength = 56
        const int countOffset = 56;
        if (buf.Length <= countOffset) return null;

        int count = buf[countOffset];
        int off = countOffset + 1;
        var names = new List<NetBiosName>();
        for (int i = 0; i < count && off + 18 <= buf.Length; i++)
        {
            string name = Encoding.ASCII.GetString(buf, off, 15).TrimEnd(' ', '\0');
            byte suffix = buf[off + 15];
            int flags = buf[off + 16] << 8 | buf[off + 17];
            names.Add(new NetBiosName(name, suffix, (flags & 0x8000) != 0));
            off += 18;
        }

        string? mac = null;
        if (off + 6 <= buf.Length)
            mac = NetworkHelper.FormatMac(buf[off..(off + 6)]);

        var computer = names.FirstOrDefault(n => n.Suffix == 0x00 && !n.IsGroup)?.Name;
        var workgroup = names.FirstOrDefault(n => n.Suffix == 0x00 && n.IsGroup)?.Name;
        var user = names.FirstOrDefault(n => n.Suffix == 0x03 && !n.IsGroup &&
                                             !string.Equals(n.Name, computer, StringComparison.OrdinalIgnoreCase))?.Name;

        return new NetBiosResult(computer, workgroup, user, mac, names);
    }
}
