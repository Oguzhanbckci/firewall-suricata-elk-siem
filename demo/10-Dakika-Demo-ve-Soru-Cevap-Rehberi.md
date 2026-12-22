# 10 Dakikalık Canlı / Kayıtlı Demo Akışı ve Soru-Cevap Rehberi

**Proje:** Firewall + Suricata + ELK ile Merkezi Log Analizi  
**Ders:** Ağ ve Bilgi Güvenliği — Dönem Projesi  
**Hazırlayan:** Oğuzhan Bıçakcı  
**Süre Sınırı:** 10 Dakika (Canlı Demo + Değerlendirme Özeti)

---

## 1. Sunum Öncesi 2 Dakikalık Hazırlık Kontrol Listesi

Sunum başlamadan önce tüm sanal makineleri ve tarayıcı sekmelerini hazır tutmak süre kaybını önler:

1. **Sanal Makinelerin Başlatılması (VirtualBox):**
   - Sırasıyla `fw01` (OPNsense), `siem01` (ELK), `web01` (DMZ DVWA/SSH) ve `kali01` (Saldırgan) makinelerini başlatın (veya kaydedilmiş `saved` durumundan 10 saniyede uyandırın).
   - Host-Only ağ bağdaştırıcısının (`192.168.10.2/24`) etkin olduğunu kontrol edin.
2. **Sağlık Doğrulama (PowerShell / SSH):**
   - Kibana yanıt kontrolü: `http://192.168.10.10:5601/api/status` → `HTTP 200 OK`
   - OPNsense WebGUI kontrolü: `https://192.168.10.1` → Firewall + Suricata çalışır durumda (`pid` aktif)
   - `web01` DMZ kontrolü: `http://203.0.113.1/` (Kali üzerinden `HTTP 302`)
3. **Tarayıcıda Açık Tutulacak 6 Sekme:**
   - **Sekme 1:** OPNsense Firewall Kuralları & Suricata IDS (`https://192.168.10.1`)
   - **Sekme 2:** Kibana **P1 — SOC Tek Panel Saldırı Görünürlüğü** (`dash-01-soc-overview`)
   - **Sekme 3:** Kibana **P2 — OPNsense Firewall Trafik ve Engelleme Analizi** (`dash-02-firewall-traffic`)
   - **Sekme 4:** Kibana **P3 — Suricata IDS/IPS Tehdit ve İmza Analizi** (`dash-03-suricata-ids`)
   - **Sekme 5:** Kibana **P4 — Log Hattı Performansı (EPS ve Gecikme)** (`dash-04-pipeline-performance`)
   - **Sekme 6:** Kibana **Stack Management → Rules** (3 Eşik Tabanlı Uyarı Kuralı ve Uyarı Geçmişi)
4. **İnteraktif İki Dilli Simülasyon ve Docker Konteyner Modu (Yeni):**
   - Sanal makineleri açmadan bile tüm mimariyi 3 saniyede anlatmak için [`simulation/index.html`](../simulation/index.html) dosyasını (veya `http://localhost:8080`) tarayıcıda açık tutun (**TR / EN** dil geçişli, sürükle-bırak paket oynatıcılı).
   - GitHub üzerinden konteyner yapısını göstermek için kök dizindeki [`docker-compose.yml`](../docker-compose.yml), [`containers/firewall-suricata/iptables.conf`](../containers/firewall-suricata/iptables.conf) ve [`configs/opnsense/pf-firewall-rules.conf`](../configs/opnsense/pf-firewall-rules.conf) dosyalarını sekmede hazır bulundurun.
5. **Canlı Demo B Planı (Ağ/RAM Aksaması Durumunda):**
   - Tüm senaryoların (`S1`–`S6`) önceden alınmış PCAP dosyaları (`evidence/pcap/`), SIEM JSON çıktıları (`evidence/logs/`) ve canlı pano ekran görüntüleri (`evidence/screenshots/`) depo içinde hazırdır; gerekirse anında `simulation/index.html` üzerinden paket simülasyonu oynatılarak ve Wireshark'tan `S1_port_scan.pcap` / `S5_eicar.pcap` açılarak devam edilebilir.

---

## 2. Dakika Dakika 10 Dakikalık Demo Planı

| Zaman Aralığı | Süre | Anlatılacak Konu ve Gösterilecek Ekran | Konuşma ve İşlem Adımları |
|---|---|---|---|
| **00:00 – 01:30** | 1,5 dk | **Amaç, Mimari Topoloji ve Etik İzolasyon** (`README.md` / `docs/01-mimari.md`) | • Projenin temel amacını vurgulayın: Firewall, IDS ve hedef sunucu loglarını tek panelden korelasyonla izlemek.<br/>• VirtualBox ağ ayarlarından **4 bölgeyi** (`WAN`, `LAN 192.168.10.0/24`, `DMZ 172.16.20.0/24`, `ATTACK 203.0.113.0/24`) gösterin.<br/>• **Etik Kural 1:** `kali01` makinesinde yalnızca izole `lab-attack` (`intnet`) kartı bulunduğunu, internet/okul ağına çıkışı olmadığını gösterin. |
| **01:30 – 03:30** | 2,0 dk | **Güvenlik Kontrol Noktaları ve Log Hattı** (`Sekme 1: OPNsense` + `security-logs.conf`) | • OPNsense üzerinde **LAN-only yönetim erişimini** (`192.168.10.1:443/22`), DMZ DNAT kurallarını (`80` ve `2222 -> 22`) ve *Varsayılan Reddet* politikasını gösterin.<br/>• Suricata `8.0.6` servisinin `em3` (`ATTACK`) ve `em2` (`DMZ`) üzerinde **Hyperscan** motoru ve `34.189` ET Open + EICAR kuralıyla çalıştığını gösterin.<br/>• `syslog-ng` → Logstash **3 ayrı UDP portu (`5514/5515/5516`)** ve ECS alan eşlemesini (`source.ip`, `network.zone`, `metrics.ingest_lag_ms`) özetleyin. |
| **03:30 – 06:30** | 3,0 dk | **Canlı Doğrulama Senaryoları ve Tek Panelden İzleme** (`kali01` + `Sekme 2–4: P1, P2, P3`) | • `kali01` terminalinden **3 kısa doğrulama komutu** çalıştırın (veya zaman filtresini test penceresine getirin):<br/>  1. **S1 Port Tarama:** `nmap -sS -Pn --top-ports 100 -T4 203.0.113.1` → **P2** üzerinde engellenen port çubuklarının (`145` block) yükselişini gösterin.<br/>  2. **S2 SSH Denemesi:** `hydra` ile `2222` portuna 8 hatalı giriş → **P1** üzerinde `Başarısız SSH Girişleri` sayacının artışını gösterin.<br/>  3. **S3 & S5 Web DPI / EICAR:** `curl http://203.0.113.1/eicar.com.txt` ve test sorguları → **P3** üzerinde Suricata imzalarının (`sid:7999999`, `ET SCAN Sqlmap`, `/etc/passwd`, `XSS`) belirdiğini gösterin.<br/>• **Kilit Gösterim:** P1 arama çubuğuna `source.ip : "203.0.113.50"` yazarak tek saldırganın Firewall, Suricata ve SSH loglarının **tek zaman çizelgesinde** alt alta çıktığını kanıtlayın. |
| **06:30 – 08:30** | 2,0 dk | **Eşik Uyarıları ve Sayısal Ölçümler** (`Sekme 5–6: P4 & Alerts` + `Wireshark`) | • **Sekme 6** üzerinden 3 eşik tabanlı uyarı kuralını gösterin: Port tarama (`>=20 block/1dk`), SSH brute-force (`>=5/1dk`), Yoğun ATTACK trafiği (`>=200/1dk`) ve `new-instance -> recovered-instance` kayıtlarını.<br/>• **Sekme 5 (P4)** üzerinden sayısal metrikleri okuyun: `4.735` log, ort. `9,34 EPS` / tepe **`750 EPS`**, medyan gecikme **`463,3 ms`** (`P95: 1.041,8 ms`).<br/>• `S4` `iperf3` sonucunu vurgulayın (`24,1 Mbps` → yük altında `9,11 Mbps`, **%62,2 düşüş**) ve Wireshark'tan örnek bir `.pcap` dosyasını (`S5_eicar.pcap`) gösterin. |
| **08:30 – 10:00** | 1,5 dk | **Sınırlılıklar, Sonuç ve Kapanış** (`Proje-Raporu.pdf`) | • Mühendislik sınırlılıklarını dürüstçe özetleyin: UDP Syslog teslim garantisi yokluğu, yüksek indirme yükünde PCAP canlı modunda gözlenen paket düşümü (%28) vs. Netmap/AF_PACKET, HTTPS şifreli trafikte DPI sınırı.<br/>• Özet cümlesi: 3 farklı güvenlik katmanı ortak ECS şemasında birleştirilmiş, tüm rubrik hedefleri (4 pano, 3 uyarı, 6 senaryo, PCAP ve sayısal ölçüm) doğrulanmıştır. Soruları davet edin. |

---

## 3. Hoca Soru-Cevap Hazırlığı (Muhtemel Sorular ve Teknik Yanıtlar)

### Soru 1: Neden Graylog yerine ELK Stack (Elasticsearch + Logstash + Kibana) tercih ettiniz?
**Yanıt:** Projenin temel hedefi olan *tek panelden görselleştirme ve eşik tabanlı uyarı* ihtiyacını Elastic Stack `8.17.2` ücretsiz Basic lisansıyla eksiksiz karşılamaktadır. Logstash hem `csv` (`filterlog`), hem iç içe `json` (`Suricata EVE`), hem de `grok` (`sshd-session` / Apache) formatlarını aynı boru hattında **ECS (Elastic Common Schema)** uyumlu şekilde ayrıştırabilir. Ayrıca Kibana Alerting modülü ekstra eklenti gerektirmeden `.es-query` tabanlı eşik uyarıları üretir ve tüm pano/görselleştirmeler `.ndjson` olarak dışa aktarılıp tekrar üretilebilir.

### Soru 2: Neden tüm Syslog trafiğini tek bir 514 portundan almak yerine 5514, 5515 ve 5516 olmak üzere üç ayrı UDP portu kullandınız?
**Yanıt:** Üç kaynağın formatı tamamen farklıdır (`filterlog` CSV, Suricata EVE JSON, `web01` metin tabanlı RFC 3164/5424). Tek portta ayrıştırma yapıldığında her gelen log satırına koşullu `grok` veya çoklu regex denemesi uygulamak gerekir; bu da özellikle yüksek EPS (`750 EPS`) altında CPU yükünü ve ayrıştırma gecikmesini (`ingest_lag_ms`) artırır. Kaynakları giriş portunda ayırmak (`UDP 5514`: firewall, `UDP 5515`: suricata, `UDP 5516`: web_host) Logstash'in her olayı doğrudan doğru ayrıştırıcıya yönlendirmesini sağlar ve yanlış etiketlemeyi önler.

### Soru 3: Ortak Alan Şeması (ECS) projeye somut olarak ne kazandırdı?
**Yanıt:** Ham loglarda kaynak IP alanı OPNsense CSV içinde 19. sütun, Suricata JSON içinde `src_ip`, SSH loglarında ise mesaj gövdesindeki IP metni olarak yer alır. Logstash filtresi tüm bu kaynakları tek bir **`source.ip`** (`ip` veri tipinde), arayüz adlarını **`network.zone`** (`WAN`, `LAN`, `DMZ`, `ATTACK`) ve kararları **`event.action`** (`block`, `pass`, `ssh_login_failed`) alanlarına eşler. Bu sayede tek bir Kibana araması (`source.ip : "203.0.113.50"`) firewall, IDS ve sunucu loglarını aynı anda korelasyonlu olarak getirir.

### Soru 4: Saldırgan VM (`kali01`) trafiğinin okul veya ev ağına çıkmadığını nasıl garanti ettiniz?
**Yanıt:** İki katmanlı izolasyon uygulandı:
1. VirtualBox seviyesinde `kali01` sanal makinesine yalnızca **`lab-attack` adlı dahili ağ (`intnet`)** bağdaştırıcısı tanımlandı; NAT, Bridged veya Host-Only bağdaştırıcısı eklenmedi.
2. IP planında gerçek yönlendirilebilir bir blok yerine **RFC 5737** tarafından belgelendirme/test için ayrılmış **`203.0.113.0/24` (TEST-NET-3)** aralığı kullanıldı. OPNsense üzerinde de `ATTACK -> LAN` trafiği açıkça engellenmiştir.

### Soru 5: Suricata IDS ile IPS modunun farkı nedir? Neden bu projede IDS kullandınız, paket düşüşü gözlemlediniz mi?
**Yanıt:** IDS (PCAP canlı modu) trafiğin bir kopyasını inceleyip alarm üretir; IPS (Netmap inline modu) ise trafiğin içinden geçerek şüpheli paketi doğrudan düşürür. Projede hem firewall'un kendi katman-3/4 engellemelerini hem de Suricata'nın katman-7 uygulama imzalarını (`S3`, `S5`) tam olarak gözlemleyebilmek ve `web01` üzerindeki korelasyonu kesmemek için Suricata IDS modunda (`em2`, `em3`, Hyperscan `hs`) çalıştırıldı. **Önemli bulgu:** S1–S6 testleri sırasında Suricata paket kaybı **`%0,00`** (`em3`: `507` paket, `0` drop) ölçülmesine rağmen, sistem kurulumundaki çoklu-GB Docker/Ubuntu indirmeleri sırasında (`429.603` paket) PCAP kullanıcı alanı tamponunda **`%28,00`** yakalama kaybı gözlendi; bunu raporun *Sınırlılıklar* bölümünde Netmap/AF_PACKET çözüm önerisiyle birlikte açıkladım.

### Soru 6: Uçtan uca log ulaşma gecikmesi (`metrics.ingest_lag_ms`) tam olarak nasıl hesaplandı?
**Yanıt:** Logstash Ruby filtresinde, olayın kaynakta oluştuğu **`@timestamp`** değeri ile olayın Logstash girdi aşamasına ulaştığı **`event.ingested`** zaman damgası arasındaki milisaniye farkı (`((ingested - timestamp) * 1000).round`) hesaplandı. S1–S6 dönemindeki `4.735` log için ortalama gecikme **`507,4 ms`**, medyan (P50) **`463,3 ms`**, P95 ise **`1.041,8 ms`** olarak ölçüldü. Saat kayması (clock skew) kaynaklı yanıltıcı negatif değerleri önlemek için tüm makinelerde aynı UTC saati kullanıldı ve negatif değerler `0` ile sınırlandı.

### Soru 7: UDP Syslog kullandığınızda paket kaybı yaşanıp yaşanmadığını nasıl doğruladınız?
**Yanıt:** Hem gönderici hem alıcı tarafında iki kontrol yapıldı:
1. OPNsense `syslog-ng-ctl stats` çıktısında `192.168.10.10:5514` ve `5515` hedefleri için `dropped: 0` olduğu doğrulandı.
2. Kontrollü testlerde (`S2` tam 8 SSH denemesi → SIEM'de tam `8` `ssh_login_failed`; `S6` `tcpreplay` `260` paket → `0` hata) üretilen olayların SIEM tarafındaki sayıyla birebir örtüştüğü görüldü. Yine de kurumsal üretim ortamları için UDP yerine TCP+TLS veya RELP önerisi *Sınırlılıklar* bölümünde belirtildi.

### Soru 8: OPNsense üzerinde "Güvenli Varsayılanlar" ilkesini nasıl uyguladınız?
**Yanıt:**
- **Default Deny (Varsayılan Reddet):** `ATTACK` ve `DMZ` bölgelerinde yalnızca açıkça izin verilen portlara (`80`, `2222->22`, `5516`) izin verildi; diğer tüm trafik (`ATTACK -> LAN`, `DMZ -> LAN`) engellendi ve loglandı.
- **Yönetim Arayüzü Kısıtlaması:** OPNsense HTTPS (`443`) ve SSH (`22`) arayüzleri yalnızca `LAN` (`192.168.10.1`) ve `127.0.0.1` üzerinde dinler; `ATTACK` veya `WAN` arayüzlerinden erişilemez.
- **SIEM Ağ ve Hesap Sınırlandırması:** Elasticsearch yalnızca `127.0.0.1:9200` üzerinde dinler (dışarıya kapalıdır); Kibana yalnızca `kibana_system` en az yetkili hizmet hesabıyla bağlanır.

### Soru 9: Ubuntu 26.04 üzerinde SSH loglarını ayrıştırırken karşılaştığınız özel bir teknik detay oldu mu?
**Yanıt:** Evet. Ubuntu 26.04 LTS içindeki OpenSSH `10.2p1`, kimlik doğrulama olaylarını klasik `sshd[PID]:` yerine **`sshd-session[PID]:`** süreç etiketiyle günlüğe yazmaktadır. İlk denemede standart `sshd` deseni eşleşmediği için Logstash `security-logs.conf` dosyasında düzenli ifade `sshd(?:-session)?\[\d+\]:` olarak güncellendi ve böylece 8 adet başarısız giriş denemesinin tamamı (`ssh_login_failed`) eksiksiz ayrıştırıldı.

### Soru 10: Suricata EICAR test dosyasını neden ilk başta yakalamadı ve bunu nasıl çözdünüz?
**Yanıt:** Suricata `8.0.6` ile gelen güncel ET Open kurallarında klasik `emerging-policy.rules` dosyasının boşaltıldığı (57 bayt) gözlemlendi. Bu durumu doğruladıktan sonra OPNsense'in kendi resmi `opnsense.test.rules` kural kümesi etkinleştirildi (`sid:7999999` — `"OPNsense test eicar virus"`). Ardından `curl http://203.0.113.1/eicar.com.txt` (68 baytlık zararsız standart test dosyası) çalıştırıldığında Suricata hem `em3` (`ATTACK`) hem `em2` (`DMZ`) üzerinden 2 alarm üretti ve Pano 3'te doğrulandı.

### Soru 11: `iperf3` testinde neden gönderici hızı 24,1 Mbps iken yük altında 9,11 Mbps'ye düştü?
**Yanıt:** S4 senaryosunda `kali01`, `fw01` arayüzüne `hping3` ile kontrollü yüksek hızlı SYN paketi gönderirken `fw01` hem stateful bağlantı tablosunu (`pf`) güncellemekte, hem her engellenen/izin verilen paket için `filterlog` üretmekte, hem de Suricata `em3`/`em2` arayüzlerinde paketleri incelemektedir. Aynı sanal makine üzerindeki tek çekirdek/sanal anahtar ve güvenlik duvarı işlem yükü nedeniyle eşzamanlı `siem01 -> web01` TCP aktarımı **`%62,2` oranında düşüş** göstermiştir (`24,1` → `9,11 Mbits/sn`). Bu ölçüm, IDS/firewall yükünün bant genişliği üzerindeki somut maliyetini göstermektedir.

### Soru 12: Şifreli bir web saldırısı (`HTTPS`) gelseydi Suricata mevcut yapıda bunu yakalayabilir miydi?
**Yanıt:** Hayır, yalnızca TLS el sıkışma (SNI/JA3/JA4 parmak izi ve sertifika) meta verilerini görürdü; URI veya HTTP yükü içindeki SQLi/XSS dizgelerini inceleyemezdi. Mevcut laboratuvarda DPI etkinliğini kanıtlamak için DMZ web servisi HTTP (80) üzerinden test edildi; gerçek sistemlerde HTTPS incelemesi için DMZ önünde TLS sonlandırma yapan bir ters vekil (Nginx/HAProxy) veya ICAP entegrasyonu gerektiği *Sınırlılıklar* bölümünde açıklandı.
