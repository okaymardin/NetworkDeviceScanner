using System.Net;
using System.Net.Sockets;
using System.Text;

namespace NetworkDeviceScanner.Services;

public sealed record DnsRecord(string Name, int Type, string Data)
{
    public string TypeName => Type switch
    {
        1 => "A",
        5 => "CNAME",
        12 => "PTR",
        13 => "HINFO",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        47 => "NSEC",
        _ => $"TYPE{Type}",
    };
}

/// <summary>
/// Cihazın 5353 portuna doğrudan (unicast) mDNS sorgusu gönderir.
/// Apple, Android, Chromecast, yazıcılar ve birçok IoT cihazı yanıt verir.
/// </summary>
public static class MdnsClient
{
    public const int TypePtr = 12;
    public const int TypeTxt = 16;
    public const int TypeSrv = 33;
    public const int TypeAny = 255;

    public static async Task<List<DnsRecord>> QueryAsync(IPAddress target, string name, int type, int timeoutMs, CancellationToken ct)
    {
        var query = BuildQuery(name, type);
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        var records = new List<DnsRecord>();
        try
        {
            await udp.SendAsync(query, new IPEndPoint(target, 5353), ct).ConfigureAwait(false);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);
            // Bazı cihazlar yanıtı birden fazla pakete bölebilir: süre dolana kadar topla.
            while (true)
            {
                var res = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
                if (!res.RemoteEndPoint.Address.Equals(target)) continue;
                records.AddRange(Parse(res.Buffer));
                cts.CancelAfter(250);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
        catch (SocketException) { }
        return records;
    }

    public static string ReverseName(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return $"{b[3]}.{b[2]}.{b[1]}.{b[0]}.in-addr.arpa";
    }

    public static async Task<string?> ReverseLookupAsync(IPAddress ip, int timeoutMs, CancellationToken ct)
    {
        string rev = ReverseName(ip);
        var records = await QueryAsync(ip, rev, TypePtr, timeoutMs, ct).ConfigureAwait(false);
        return records.FirstOrDefault(r => r.Type == TypePtr && r.Name.Equals(rev, StringComparison.OrdinalIgnoreCase))?.Data
               ?? records.FirstOrDefault(r => r.Type == TypePtr && r.Name.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase))?.Data;
    }

    private static byte[] BuildQuery(string name, int type)
    {
        var p = new List<byte>
        {
            (byte)Random.Shared.Next(1, 256), (byte)Random.Shared.Next(256),
            0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        };
        foreach (var label in name.TrimEnd('.').Split('.'))
        {
            var b = Encoding.UTF8.GetBytes(label);
            p.Add((byte)b.Length);
            p.AddRange(b);
        }
        p.Add(0);
        p.Add((byte)(type >> 8));
        p.Add((byte)type);
        p.Add(0);
        p.Add(1);
        return p.ToArray();
    }

    public static List<DnsRecord> Parse(byte[] buf)
    {
        var list = new List<DnsRecord>();
        if (buf.Length < 12) return list;
        int qd = buf[4] << 8 | buf[5];
        int total = (buf[6] << 8 | buf[7]) + (buf[8] << 8 | buf[9]) + (buf[10] << 8 | buf[11]);
        int off = 12;
        try
        {
            for (int i = 0; i < qd; i++)
            {
                ReadName(buf, ref off);
                off += 4;
            }
            for (int i = 0; i < total; i++)
            {
                string name = ReadName(buf, ref off);
                int type = buf[off] << 8 | buf[off + 1];
                off += 8; // tip + sınıf + TTL
                int rdlen = buf[off] << 8 | buf[off + 1];
                off += 2;
                int start = off;
                string data = FormatRdata(buf, start, rdlen, type);
                off = start + rdlen;
                list.Add(new DnsRecord(name, type, data));
            }
        }
        catch (IndexOutOfRangeException) { }
        catch (ArgumentException) { }
        return list;
    }

    private static string FormatRdata(byte[] buf, int start, int len, int type)
    {
        int o = start;
        switch (type)
        {
            case 1 when len == 4:
                return new IPAddress(buf.AsSpan(start, 4)).ToString();
            case 28 when len == 16:
                return new IPAddress(buf.AsSpan(start, 16)).ToString();
            case 5:
            case 12:
                return ReadName(buf, ref o);
            case 33:
                int port = buf[start + 4] << 8 | buf[start + 5];
                o = start + 6;
                return $"{ReadName(buf, ref o)}:{port}";
            case 13:
            case 16:
                var parts = new List<string>();
                while (o < start + len)
                {
                    int l = buf[o++];
                    if (l > 0) parts.Add(Encoding.UTF8.GetString(buf, o, l));
                    o += l;
                }
                return type == 13 && parts.Count >= 2
                    ? $"CPU={parts[0]}, OS={parts[1]}"
                    : string.Join("; ", parts);
            default:
                return $"({len} bayt)";
        }
    }

    private static string ReadName(byte[] buf, ref int off)
    {
        var labels = new List<string>();
        int o = off;
        int? returnOff = null;
        int jumps = 0;
        while (true)
        {
            int len = buf[o];
            if (len == 0) { o++; break; }
            if ((len & 0xC0) == 0xC0)
            {
                int ptr = (len & 0x3F) << 8 | buf[o + 1];
                returnOff ??= o + 2;
                o = ptr;
                if (++jumps > 30) throw new ArgumentException("DNS adı döngüsü");
                continue;
            }
            labels.Add(Encoding.UTF8.GetString(buf, o + 1, len));
            o += len + 1;
        }
        off = returnOff ?? o;
        return string.Join(".", labels);
    }
}
