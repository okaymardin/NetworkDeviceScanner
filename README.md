# Ağ Cihaz Tarayıcı (NetworkDeviceScanner)

Aynı ağa bağlı cihazları bulan ve her cihaz hakkında toplanabilen tüm bilgileri gösteren Windows Forms uygulaması (.NET 9).

> **⚠️ Sorumluluk Reddi:** Bu yazılım **"olduğu gibi"** sunulur ve **hiçbir garanti verilmez**. Yazılımın kullanımından doğan **tüm sorumluluk kullanıcıya aittir**; hak sahibi, mevzuatın izin verdiği azami ölçüde **hiçbir sorumluluk kabul etmez**. Yazılımı yalnızca sahibi olduğunuz veya taramak için **açık izin aldığınız** ağlarda kullanınız. Ayrıntılar için aşağıdaki [Lisans ve Sorumluluk Reddi](#lisans-ve-sorumluluk-reddi) bölümüne ve [LICENSE](LICENSE) dosyasına bakınız.

## Özellikler
- Bilgisayardaki her aktif ağ kartı ayrı bir sekmede taranır.
- Cihaz bulma: ICMP ping + ARP (ping'i engelleyen cihazlar da bulunur).
- Liste: IP, ad, MAC, üretici, yanıt süresi, not (model, rol, işletim sistemi ipucu).
- Ad kaynakları: DNS, NetBIOS, multicast mDNS/Bonjour, UPnP/SSDP, pasif DHCP dinleyici.
- Üretici: gömülü tam IEEE OUI kaydı (~59.000 kayıt), bulunamazsa çevrimiçi sorgu (yalnızca ilk 3 bayt gönderilir).
- Cihaza tıklayınca detay penceresi: ping istatistikleri, TTL, isim çözümleme, NetBIOS, mDNS servisleri, UPnP, SNMP, açık TCP portları, HTTP/TLS/banner bilgileri ve tahmini cihaz türü / işletim sistemi.
- Veritabanı veya kalıcı veri yoktur; her şey bellekte tutulur.

## Çalıştırma
Derlenmiş tek dosyalık exe [Releases](../../releases) sayfasındadır. Kaynaktan çalıştırmak için:
```
dotnet run
```

`Resources/oui.tsv.gz`, Wireshark'ın IEEE kaydından üretilen `manuf` listesinden oluşturulmuştur.

## Lisans ve Sorumluluk Reddi

**Telif Hakkı © 2026 Okay. Tüm hakları saklıdır.**

Bu yazılım açık kaynak değildir. Yazılımın kullanımı [LICENSE](LICENSE) dosyasındaki **Son Kullanıcı Lisans Sözleşmesi ve Sorumluluk Reddi Beyanı**'na tabidir. Yazılımı indirmeniz, çalıştırmanız veya kullanmanız bu sözleşmenin tüm hükümlerini kabul ettiğiniz anlamına gelir. Aşağıdaki özet bilgilendirme amaçlıdır; bağlayıcı metin LICENSE dosyasıdır.

### Kullanım izni
- Yazılımın derlenmiş hali; münhasır olmayan, devredilemez, bedelsiz ve her zaman geri alınabilir şekilde, yalnızca **kullanım** için lisanslanır.
- Hak sahibinin yazılı izni olmadan yazılım **kopyalanamaz, değiştirilemez, dağıtılamaz, satılamaz, kiralanamaz** ve emredici hükümlerin izin verdiği haller dışında tersine mühendisliğe tabi tutulamaz.
- Yazılım yalnızca kullanıcının **sahibi olduğu, yönettiği veya taramak için açık ve önceden izin aldığı** ağlarda kullanılabilir.

### Garanti reddi
Yazılım **"OLDUĞU GİBİ" ve "MEVCUT HALİYLE"** sunulur. Ticari elverişlilik, belirli bir amaca uygunluk, doğruluk, güvenilirlik, kesintisiz/hatasız çalışma, güvenlik ve üçüncü kişi haklarını ihlal etmeme dahil **açık veya örtülü hiçbir garanti verilmez**. Yazılımın gösterdiği cihaz adı, üretici, işletim sistemi ve cihaz türü bilgileri **tahmindir**, doğru veya eksiksiz olmayabilir. Destek, bakım veya güncelleme yükümlülüğü yoktur.

### Sorumluluğun reddi
- Yazılımın kullanımından, kullanılamamasından veya kullanım sonuçlarından doğan **tüm sorumluluk münhasıran kullanıcıya aittir**. Kullanıcı yazılımı kendi iradesiyle ve **riski tamamen kendisine ait olmak üzere** kullanır.
- Yürürlükteki mevzuatın izin verdiği azami ölçüde hak sahibi; sözleşme, haksız fiil veya başka herhangi bir hukuki sebebe dayansın, **doğrudan veya dolaylı hiçbir zarardan** sorumlu değildir. Bu kapsamda veri, kâr, gelir veya iş kaybı; ağ ya da cihazlarda arıza, kesinti, engellenme veya güvenlik ihlali; yetkisiz veya mevzuata aykırı kullanımdan doğan **idari, hukuki ve cezai sonuçlar**; üçüncü kişi talepleri ve üçüncü taraf hizmetlerin hataları yer alır, ancak bunlarla sınırlı değildir.
- Kullanıcı, yazılımı sözleşmeye veya mevzuata aykırı kullanması nedeniyle hak sahibine yöneltilecek her türlü talep, dava ve masraftan **hak sahibini ari tutmayı ve zararını tazmin etmeyi** kabul eder.
- Bu hükümler, 6098 sayılı Türk Borçlar Kanunu m.115 gibi sorumluluğun önceden kaldırılmasını sınırlayan **emredici hükümlerin izin verdiği azami ölçüde** uygulanır.

### Kullanıcının yasal yükümlülükleri
Bu yazılım ping, ARP, port taraması, servis sorgulama ve pasif DHCP dinleme gibi işlemler yapar. Bu işlemler bazı ağlarda izne tabi olabilir, güvenlik sistemlerince saldırı olarak algılanabilir veya hizmet kesintisine yol açabilir. Kullanıcı; gerekli tüm izinleri almaktan ve başta **5237 sayılı Türk Ceza Kanunu m.243-245 (bilişim suçları)**, **6698 sayılı Kişisel Verilerin Korunması Kanunu**, 5651 sayılı Kanun ve 5846 sayılı Fikir ve Sanat Eserleri Kanunu olmak üzere yürürlükteki tüm mevzuata uymaktan **bizzat ve münhasıran sorumludur**. Yazılımla elde edilen kişisel verilerin işlenmesinden doğan yükümlülükler kullanıcıya aittir.

### Üçüncü taraf bileşenler
- MAC üretici listesi IEEE kayıt verilerinden (Wireshark `manuf` listesi aracılığıyla) derlenmiştir; bu verilerin hakları ilgili sahiplerine aittir.
- Çevrimiçi üretici sorgusu için `api.macvendors.com` hizmetine MAC adresinin yalnızca ilk 3 baytı gönderilebilir; bu hizmet kendi kullanım koşullarına tabidir.
- Tek dosyalık exe, kendi lisans koşullarına tabi olan Microsoft .NET çalışma ortamını içerir.

Uygulanacak hukuk Türkiye Cumhuriyeti hukukudur.
