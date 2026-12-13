using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace NetworkDeviceScanner.Services;

public sealed record KnownPort(int Port, string Name);

/// <summary>TCP port denemesi, HTTP/HTTPS ve metin banner'ı okuma.</summary>
public static partial class ServiceProbe
{
    public static readonly KnownPort[] CommonPorts =
    [
        new(21, "FTP"), new(22, "SSH"), new(23, "Telnet"), new(25, "SMTP"), new(53, "DNS"),
        new(80, "HTTP"), new(81, "HTTP (alternatif)"), new(88, "Kerberos"), new(110, "POP3"),
        new(111, "RPCbind / NFS"), new(135, "Microsoft RPC"), new(139, "NetBIOS oturum (SMB)"),
        new(143, "IMAP"), new(389, "LDAP"), new(443, "HTTPS"), new(445, "SMB (Windows dosya paylaşımı)"),
        new(465, "SMTPS"), new(515, "LPD (yazıcı)"), new(548, "AFP (Apple dosya paylaşımı)"),
        new(554, "RTSP (kamera / medya akışı)"), new(587, "SMTP gönderim"), new(631, "IPP (yazıcı)"),
        new(636, "LDAPS"), new(873, "rsync"), new(993, "IMAPS"), new(995, "POP3S"), new(1080, "SOCKS proxy"),
        new(1433, "Microsoft SQL Server"), new(1521, "Oracle DB"), new(1883, "MQTT (IoT)"),
        new(2049, "NFS"), new(2375, "Docker API"), new(3000, "HTTP (geliştirme)"), new(3306, "MySQL / MariaDB"),
        new(3389, "RDP (Uzak Masaüstü)"), new(4443, "HTTPS (alternatif)"), new(5000, "UPnP / HTTP"),
        new(5001, "HTTPS (Synology vb.)"), new(5060, "SIP (VoIP)"), new(5357, "WSDAPI (Windows ağ keşfi)"),
        new(5432, "PostgreSQL"), new(5555, "ADB (Android hata ayıklama)"), new(5900, "VNC"),
        new(5985, "WinRM"), new(6379, "Redis"), new(7000, "AirPlay"), new(7547, "TR-069 (ISS modem yönetimi)"),
        new(8000, "HTTP (alternatif)"), new(8008, "HTTP (Google Cast)"), new(8009, "Google Cast"),
        new(8060, "Roku ECP"), new(8080, "HTTP proxy / alternatif"), new(8081, "HTTP (alternatif)"),
        new(8443, "HTTPS (alternatif)"), new(8554, "RTSP (alternatif)"), new(8883, "MQTT TLS"),
        new(8888, "HTTP (alternatif)"), new(9000, "HTTP / Portainer vb."), new(9100, "JetDirect (yazıcı)"),
        new(9443, "HTTPS (alternatif)"), new(10000, "Webmin"), new(27017, "MongoDB"),
        new(32400, "Plex Media Server"), new(37777, "Dahua DVR/NVR"), new(49152, "UPnP (dinamik)"),
        new(62078, "Apple iPhone/iPad senkronizasyon"),
    ];

    public static readonly HashSet<int> HttpPorts = [80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 49152];
    public static readonly HashSet<int> HttpsPorts = [443, 4443, 5001, 8443, 9443];
    public static readonly HashSet<int> BannerPorts = [21, 22, 23, 25, 110, 143, 587, 3306, 5900];

    /// <summary>Bağlantı süresini ms olarak döner, kapalıysa -1.</summary>
    public static async Task<long> TryConnectAsync(IPAddress ip, int port, int timeoutMs, CancellationToken ct)
    {
        using var client = new TcpClient(AddressFamily.InterNetwork);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        var sw = Stopwatch.StartNew();
        try
        {
            await client.ConnectAsync(ip, port, cts.Token).ConfigureAwait(false);
            return sw.ElapsedMilliseconds;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return -1; }
    }

    public static async Task<string?> GrabBannerAsync(IPAddress ip, int port, CancellationToken ct)
    {
        using var client = new TcpClient(AddressFamily.InterNetwork);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(3000);
        try
        {
            await client.ConnectAsync(ip, port, cts.Token).ConfigureAwait(false);
            var stream = client.GetStream();
            var buf = new byte[1024];
            int n = await stream.ReadAsync(buf, cts.Token).ConfigureAwait(false);
            if (n <= 0) return null;
            var sb = new StringBuilder();
            foreach (var b in buf.AsSpan(0, n))
                sb.Append(b is >= 0x20 and < 0x7F ? (char)b : ' ');
            var text = MultiSpace().Replace(sb.ToString(), " ").Trim();
            return text.Length == 0 ? null : text.Length > 200 ? text[..200] + "…" : text;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return null; }
    }

    public static async Task<List<KeyValuePair<string, string>>> HttpProbeAsync(
        IPAddress ip, int port, bool tls, CancellationToken ct)
    {
        var rows = new List<KeyValuePair<string, string>>();
        var certRows = new List<KeyValuePair<string, string>>();

        using var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
            {
                if (cert != null && certRows.Count == 0)
                {
                    certRows.Add(new("TLS sertifika konusu", cert.Subject));
                    certRows.Add(new("TLS sertifika yayıncısı", cert.Issuer));
                    certRows.Add(new("TLS geçerlilik", $"{cert.NotBefore:dd.MM.yyyy} – {cert.NotAfter:dd.MM.yyyy}"));
                    var san = cert.Extensions.FirstOrDefault(e => e.Oid?.Value == "2.5.29.17");
                    if (san != null) certRows.Add(new("TLS alternatif adlar (SAN)", san.Format(false)));
                    certRows.Add(new("TLS doğrulama", errors == System.Net.Security.SslPolicyErrors.None
                        ? "Geçerli" : $"Güvenilmeyen ({errors})"));
                }
                return true;
            },
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetworkDeviceScanner");

        try
        {
            string url = $"{(tls ? "https" : "http")}://{ip}:{port}/";
            using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            rows.Add(new("Durum kodu", $"{(int)resp.StatusCode} {resp.ReasonPhrase}"));

            void Header(string name, string label)
            {
                if (resp.Headers.TryGetValues(name, out var v) ||
                    resp.Content.Headers.TryGetValues(name, out v))
                    rows.Add(new(label, string.Join(", ", v)));
            }

            Header("Server", "Sunucu (Server)");
            Header("X-Powered-By", "X-Powered-By");
            Header("WWW-Authenticate", "Kimlik doğrulama (realm)");
            Header("Location", "Yönlendirme");
            Header("Content-Type", "İçerik türü");

            await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            var buf = new byte[128 * 1024];
            int total = 0, n;
            using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            readCts.CancelAfter(4000);
            try
            {
                while (total < buf.Length &&
                       (n = await stream.ReadAsync(buf.AsMemory(total), readCts.Token).ConfigureAwait(false)) > 0)
                    total += n;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }

            var body = Encoding.UTF8.GetString(buf, 0, total);
            var m = TitleRegex().Match(body);
            if (m.Success)
            {
                var title = WebUtility.HtmlDecode(MultiSpace().Replace(m.Groups[1].Value, " ")).Trim();
                if (title.Length > 0) rows.Add(new("Sayfa başlığı", title));
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            rows.Add(new("Hata", ex.GetBaseException().Message));
        }

        rows.AddRange(certRows);
        return rows;
    }

    [GeneratedRegex(@"<title[^>]*>(.*?)</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex TitleRegex();

    [GeneratedRegex(@"\s+")]
    private static partial Regex MultiSpace();
}
