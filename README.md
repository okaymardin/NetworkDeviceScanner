# Ağ Cihaz Tarayıcı (NetworkDeviceScanner)

Aynı ağa bağlı cihazları bulan ve her cihaz hakkında toplanabilen tüm bilgileri gösteren Windows Forms uygulaması (.NET 9).

## Özellikler
- Bilgisayardaki her aktif ağ kartı ayrı bir sekmede taranır.
- Cihaz bulma: ICMP ping + ARP (ping'i engelleyen cihazlar da bulunur).
- Liste: IP, ad, MAC, üretici, yanıt süresi, not (model, rol, işletim sistemi ipucu).
- Ad kaynakları: DNS, NetBIOS, multicast mDNS/Bonjour, UPnP/SSDP, pasif DHCP dinleyici.
- Üretici: gömülü tam IEEE OUI kaydı (~59.000 kayıt), bulunamazsa çevrimiçi sorgu (yalnızca ilk 3 bayt gönderilir).
- Cihaza tıklayınca detay penceresi: ping istatistikleri, TTL, isim çözümleme, NetBIOS, mDNS servisleri, UPnP, SNMP, açık TCP portları, HTTP/TLS/banner bilgileri ve tahmini cihaz türü / işletim sistemi.
- Veritabanı veya kalıcı veri yoktur; her şey bellekte tutulur.

## Çalıştırma
```
dotnet run
```

`Resources/oui.tsv.gz`, Wireshark'ın IEEE kaydından üretilen `manuf` listesinden oluşturulmuştur.
