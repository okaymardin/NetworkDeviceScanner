using System.Net;
using System.Net.Sockets;
using System.Text;

namespace NetworkDeviceScanner.Services;

/// <summary>Minimal SNMP v2c GET istemcisi (yalnızca "system" grubu için).</summary>
public static class SnmpClient
{
    public static readonly (string Oid, string Name)[] SystemOids =
    [
        ("1.3.6.1.2.1.1.5.0", "sysName (Ad)"),
        ("1.3.6.1.2.1.1.1.0", "sysDescr (Açıklama)"),
        ("1.3.6.1.2.1.1.2.0", "sysObjectID"),
        ("1.3.6.1.2.1.1.3.0", "sysUpTime (Çalışma süresi)"),
        ("1.3.6.1.2.1.1.4.0", "sysContact (İletişim)"),
        ("1.3.6.1.2.1.1.6.0", "sysLocation (Konum)"),
    ];

    public static async Task<List<(string Oid, string Value)>?> GetAsync(
        IPAddress ip, string community, IEnumerable<string> oids, int timeoutMs, CancellationToken ct)
    {
        int requestId = Random.Shared.Next(1, int.MaxValue);
        var varbinds = oids.Select(o => Seq(Concat(Tlv(0x06, EncodeOid(o)), [0x05, 0x00]))).ToArray();
        var pdu = Tlv(0xA0, Concat(Int(requestId), Int(0), Int(0), Seq(Concat(varbinds))));
        var message = Seq(Concat(Int(1) /* v2c */, Tlv(0x04, Encoding.ASCII.GetBytes(community)), pdu));

        using var udp = new UdpClient(AddressFamily.InterNetwork);
        try
        {
            await udp.SendAsync(message, new IPEndPoint(ip, 161), ct).ConfigureAwait(false);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);
            var res = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
            return ParseResponse(res.Buffer);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (SocketException) { return null; }
    }

    // ------------------------------------------------------------ BER kodlama

    private static byte[] Concat(params byte[][] parts) => parts.SelectMany(p => p).ToArray();

    private static byte[] Seq(byte[] content) => Tlv(0x30, content);

    private static byte[] Tlv(byte tag, byte[] content)
    {
        int len = content.Length;
        byte[] l = len < 128 ? [(byte)len]
            : len < 256 ? [0x81, (byte)len]
            : [0x82, (byte)(len >> 8), (byte)len];
        return [tag, .. l, .. content];
    }

    private static byte[] Int(int v)
    {
        var b = BitConverter.GetBytes(v);
        if (BitConverter.IsLittleEndian) Array.Reverse(b);
        int i = 0;
        while (i < 3 && ((b[i] == 0x00 && (b[i + 1] & 0x80) == 0) || (b[i] == 0xFF && (b[i + 1] & 0x80) != 0)))
            i++;
        return Tlv(0x02, b[i..]);
    }

    private static byte[] EncodeOid(string oid)
    {
        var parts = oid.Split('.').Select(uint.Parse).ToArray();
        var res = new List<byte> { (byte)(parts[0] * 40 + parts[1]) };
        for (int i = 2; i < parts.Length; i++)
        {
            uint v = parts[i];
            var stack = new Stack<byte>();
            stack.Push((byte)(v & 0x7F));
            v >>= 7;
            while (v > 0)
            {
                stack.Push((byte)((v & 0x7F) | 0x80));
                v >>= 7;
            }
            res.AddRange(stack);
        }
        return res.ToArray();
    }

    // ------------------------------------------------------------ BER çözümleme

    private readonly record struct Node(byte Tag, byte[] Buf, int Start, int Length)
    {
        public ReadOnlySpan<byte> Span => Buf.AsSpan(Start, Length);
    }

    private static Node ReadTlv(byte[] b, ref int off)
    {
        byte tag = b[off++];
        int len = b[off++];
        if ((len & 0x80) != 0)
        {
            int n = len & 0x7F;
            len = 0;
            for (int i = 0; i < n; i++) len = len << 8 | b[off++];
        }
        if (off + len > b.Length) throw new IndexOutOfRangeException();
        var node = new Node(tag, b, off, len);
        off += len;
        return node;
    }

    private static List<Node> Children(Node n)
    {
        var list = new List<Node>();
        int o = n.Start;
        while (o < n.Start + n.Length) list.Add(ReadTlv(n.Buf, ref o));
        return list;
    }

    private static List<(string, string)>? ParseResponse(byte[] buf)
    {
        try
        {
            int off = 0;
            var root = ReadTlv(buf, ref off);
            var top = Children(root);
            if (top.Count < 3 || top[2].Tag != 0xA2) return null;
            var pdu = Children(top[2]);
            if (pdu.Count < 4) return null;
            var result = new List<(string, string)>();
            foreach (var vb in Children(pdu[3]))
            {
                var c = Children(vb);
                if (c.Count < 2) continue;
                result.Add((DecodeOid(c[0].Span), FormatValue(c[1])));
            }
            return result;
        }
        catch { return null; }
    }

    private static string DecodeOid(ReadOnlySpan<byte> b)
    {
        if (b.Length == 0) return "";
        var parts = new List<ulong>();
        int first = b[0];
        parts.Add(first >= 80 ? 2UL : (ulong)(first / 40));
        parts.Add(first >= 80 ? (ulong)(first - 80) : (ulong)(first % 40));
        ulong v = 0;
        for (int i = 1; i < b.Length; i++)
        {
            v = v << 7 | (uint)(b[i] & 0x7F);
            if ((b[i] & 0x80) == 0) { parts.Add(v); v = 0; }
        }
        return string.Join(".", parts);
    }

    private static ulong ReadUInt(ReadOnlySpan<byte> b)
    {
        ulong v = 0;
        foreach (var x in b) v = v << 8 | x;
        return v;
    }

    private static long ReadInt(ReadOnlySpan<byte> b)
    {
        if (b.Length == 0) return 0;
        long v = (b[0] & 0x80) != 0 ? -1 : 0;
        foreach (var x in b) v = v << 8 | x;
        return v;
    }

    private static string FormatValue(Node n)
    {
        var s = n.Span;
        switch (n.Tag)
        {
            case 0x02: return ReadInt(s).ToString();
            case 0x04:
                bool printable = true;
                foreach (var c in s)
                    if (c < 0x20 && c != '\r' && c != '\n' && c != '\t') { printable = false; break; }
                return printable ? Encoding.UTF8.GetString(s).Trim() : Convert.ToHexString(s);
            case 0x05: return "(boş)";
            case 0x06: return DecodeOid(s);
            case 0x40 when s.Length == 4: return new IPAddress(s).ToString();
            case 0x41:
            case 0x42:
            case 0x46:
            case 0x47:
                return ReadUInt(s).ToString();
            case 0x43:
                var t = TimeSpan.FromMilliseconds(ReadUInt(s) * 10.0);
                return $"{(int)t.TotalDays} gün {t.Hours:00}:{t.Minutes:00}:{t.Seconds:00}";
            case 0x80: return "(nesne yok)";
            case 0x81: return "(örnek yok)";
            case 0x82: return "(MIB sonu)";
            default: return Convert.ToHexString(s);
        }
    }
}
