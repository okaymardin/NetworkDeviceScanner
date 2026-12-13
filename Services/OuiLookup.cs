using System.Collections.Concurrent;
using System.IO.Compression;
using System.Text;

namespace NetworkDeviceScanner.Services;

/// <summary>
/// MAC adresinden üretici bulma. Uygulamaya gömülü tam IEEE kaydı (MA-L /24, MA-M /28, MA-S /36;
/// Wireshark "manuf" listesinden üretilmiş, ~59.000 kayıt) kullanılır.
/// Kayıtta olmayanlar için isteğe bağlı çevrimiçi sorgu yapılır (yalnızca ilk 3 bayt gönderilir).
/// Hiçbir şey diske yazılmaz; sonuçlar yalnızca bellekte tutulur.
/// </summary>
public static class OuiLookup
{
    private const string ResourceName = "NetworkDeviceScanner.Resources.oui.tsv.gz";

    private static readonly Lazy<Dictionary<string, string>> Registry =
        new(LoadRegistry, LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>Sanal makine adaptörleri: kayıttaki ada "(Sanal)" eklenir.</summary>
    private static readonly HashSet<string> VirtualPrefixes =
        new(["000569", "000C29", "001C14", "005056", "00155D", "080027", "0A0027", "525400"], StringComparer.OrdinalIgnoreCase);

    private static readonly ConcurrentDictionary<string, string?> OnlineCache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly SemaphoreSlim OnlineGate = new(1, 1);
    private static DateTime _lastOnline = DateTime.MinValue;
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(5) };

    public static int RegistryCount => Registry.Value.Count;

    /// <summary>Kaydı arka planda önceden yükler (ilk taramada gecikme olmasın).</summary>
    public static Task PreloadAsync() => Task.Run(() => _ = Registry.Value);

    private static Dictionary<string, string> LoadRegistry()
    {
        var dict = new Dictionary<string, string>(64_000, StringComparer.OrdinalIgnoreCase);
        try
        {
            using var res = typeof(OuiLookup).Assembly.GetManifestResourceStream(ResourceName);
            if (res == null) return dict;
            using var gz = new GZipStream(res, CompressionMode.Decompress);
            using var reader = new StreamReader(gz, Encoding.UTF8);
            string? line;
            while ((line = reader.ReadLine()) != null)
            {
                int tab = line.IndexOf('\t');
                if (tab <= 0) continue;
                dict[line[..tab]] = line[(tab + 1)..];
            }
        }
        catch
        {
            // Kaynak okunamazsa yalnızca çevrimiçi sorgu kullanılır.
        }
        return dict;
    }

    private static string? Hex(string? mac)
    {
        var b = NetworkHelper.ParseMac(mac);
        return b == null || b.Length < 3 ? null : Convert.ToHexString(b);
    }

    /// <summary>Çevrimdışı arama: önce /36, sonra /28, sonra /24 blok denenir.</summary>
    public static string? Lookup(string? mac)
    {
        var hex = Hex(mac);
        if (hex == null) return null;

        var reg = Registry.Value;
        foreach (int len in new[] { 9, 7, 6 })
        {
            if (hex.Length < len) continue;
            if (reg.TryGetValue(hex[..len], out var name))
            {
                // MA-M / MA-S blokları büyük kuruluş adı altında da kayıtlı olabilir ("IEEE Registration Authority").
                if (len == 6 && name.StartsWith("IEEE Registration Authority", StringComparison.OrdinalIgnoreCase))
                    continue;
                return VirtualPrefixes.Contains(hex[..6]) ? $"{name} (Sanal)" : name;
            }
        }

        if (NetworkHelper.IsLocallyAdministered(mac)) return "(Rastgele / özel MAC)";
        return OnlineCache.TryGetValue(hex[..6], out var cached) ? cached : null;
    }

    /// <summary>Çevrimdışı kayıtta yoksa ve MAC evrenselse çevrimiçi sorgulanmaya değer mi?</summary>
    public static bool NeedsOnline(string? mac)
    {
        var hex = Hex(mac);
        return hex != null && Lookup(mac) == null && !NetworkHelper.IsLocallyAdministered(mac)
               && !OnlineCache.ContainsKey(hex[..6]);
    }

    /// <summary>
    /// api.macvendors.com üzerinden üretici sorgusu (yalnızca OUI gönderilir).
    /// Servis saniyede ~1 isteğe izin verdiği için istekler sıraya alınır; sonuç bellekte önbelleklenir.
    /// </summary>
    public static async Task<string?> LookupOnlineAsync(string mac, CancellationToken ct)
    {
        var hex = Hex(mac);
        if (hex == null || NetworkHelper.IsLocallyAdministered(mac)) return null;
        string key = hex[..6];
        if (OnlineCache.TryGetValue(key, out var cached)) return cached;

        await OnlineGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (OnlineCache.TryGetValue(key, out cached)) return cached;

            var wait = _lastOnline.AddMilliseconds(1100) - DateTime.UtcNow;
            if (wait > TimeSpan.Zero) await Task.Delay(wait, ct).ConfigureAwait(false);
            _lastOnline = DateTime.UtcNow;

            string oui = $"{key[..2]}:{key[2..4]}:{key[4..6]}";
            using var resp = await Http.GetAsync($"https://api.macvendors.com/{oui}", ct).ConfigureAwait(false);
            string? result = null;
            if (resp.IsSuccessStatusCode)
            {
                var text = (await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false)).Trim();
                if (text.Length is > 0 and < 200) result = text;
            }
            // 404 = bilinmiyor (önbelleğe alınır); 429 vb. geçici hatalar önbelleğe alınmaz.
            if (resp.IsSuccessStatusCode || resp.StatusCode == System.Net.HttpStatusCode.NotFound)
                OnlineCache[key] = result;
            return result;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return null; }
        finally { OnlineGate.Release(); }
    }
}
