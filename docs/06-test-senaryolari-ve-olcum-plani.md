# 6. Test Senaryoları, Sayısal Ölçüm Metodolojisi ve Kanıt Planı

Bu belge, değerlendirme kriterlerindeki **"En az 5 senaryo; beklenen/gerçekleşen tablo; sayısal ölçümler; kanıt (log, pcap, çıktı)"** gereksinimini karşılamak üzere izole laboratuvar ağında uygulanan **6 kontrollü doğrulama senaryosunu** tanımlar.

> **Etik Uyumluluk:** Tüm doğrulama trafikleri yalnızca `lab-attack` (`203.0.113.0/24`) ve `lab-dmz` (`172.16.20.0/24`) iç sanal anahtarlarında gerçekleştirilir; okul/ev ağına veya gerçek internete hiçbir test paketi çıkmaz.

---

## 6.1 Doğrulama Senaryoları ve Beklenen / Gerçekleşen Tablosu

| Kod | Senaryo Adı | Kullanılan Kontrollü Araç | Beklenen Firewall / IDS Tespiti | Beklenen SIEM Panosu & Uyarı | Gerçekleşen Sonuç | Kanıt Dosyaları |
|---|---|---|---|---|---|---|
| **S1** | Ağ Keşfi ve Port Tarama Doğrulaması | `nmap` (TCP SYN port taraması, 1–1000 aralığı) | Kapalı portlarda OPNsense `filterlog` `block` kayıtları; açık portlarda Suricata `ET SCAN` imzaları | **Pano 2** engellenen port grafiğinde artış + **Uyarı Kuralı 1** (`>=20 block / 1 dk`) tetiklenmesi | *(test sonrası doldurulacak)* | `evidence/pcap/S1_port_scan.pcap`<br/>`evidence/logs/S1_siem.json` |
| **S2** | SSH Kimlik Doğrulama Dayanıklılık Testi | Çoklu ardışık hatalı SSH oturum açma denemesi (`TCP 2222 -> 22`) | `web01` `sshd` üzerinden `Failed password` logları (`UDP 5516`) + Suricata SSH tarama imzası | **Pano 1** başarısız SSH sayacında artış + **Uyarı Kuralı 2** (`>=5 başarısız giriş / 1 dk`) tetiklenmesi | *(test sonrası doldurulacak)* | `evidence/pcap/S2_ssh_auth.pcap`<br/>`evidence/logs/S2_auth.json` |
| **S3** | Web Uygulama Katmanı (HTTP) İmza Doğrulaması | DMZ DVWA servisine (`TCP 80`) kontrollü HTTP parametre istekleri (`curl`) | Suricata HTTP derin paket inceleme (DPI) kurallarının (`ET WEB_SERVER`) tetiklenmesi ve `url.original` alanında kaydedilmesi | **Pano 3** Suricata imza ve şüpheli URL tablolarında görünürlük | *(test sonrası doldurulacak)* | `evidence/pcap/S3_http_dpi.pcap`<br/>`evidence/logs/S3_suricata.json` |
| **S4** | Yoğun Trafik Yükü ve Bant Genişliği Etkisi | Kontrollü paket üreteci (`hping3`) + `iperf3` TCP bant genişliği testi | Yoğun paket akışı kaydı; normal durum ile yük altındaki `iperf3` throughput (Mbps) değişiminin ölçülmesi | **Pano 1 & 4** olay hacmi sıçraması + **Uyarı Kuralı 3** (`>=200 olay / 1 dk`) tetiklenmesi | *(test sonrası doldurulacak)* | `evidence/measurements/S4_iperf3_baseline.txt`<br/>`evidence/measurements/S4_iperf3_load.txt` |
| **S5** | Standart EICAR Test Dosyası Tespiti | `curl` ile `web01` üzerindeki `/eicar.com.txt` (68 bayt standart test dizgesi) indirilmesi | Suricata `ET INFO` / `EICAR` imzasının tetiklenmesi *(IPS moduna alındığında indirme bağlantısının kesilmesi)* | **Pano 3** üzerinde EICAR imzası ve hedef dosya URL kaydı | *(test sonrası doldurulacak)* | `evidence/pcap/S5_eicar.pcap`<br/>`evidence/logs/S5_eicar.json` |
| **S6** | PCAP Yeniden Oynatma ve Log Hattı Kapasite Ölçümü | `tcpreplay` ile kayıtlı örnek `.pcap` trafiğinin belirli hızlarda oynatılması | Gönderilen paket/olay sayısı ile Elasticsearch'e yazılan kayıt sayısının karşılaştırılması (kayıp oranı %) | **Pano 4** üzerinde tepe **EPS** ve milisaniye cinsinden **`metrics.ingest_lag_ms`** eğrisi | *(test sonrası doldurulacak)* | `evidence/measurements/S6_eps_latency.md` |

---

## 6.2 Sayısal Ölçüm Metrikleri

Her senaryo sonunda `siem01` üzerinde [`scenarios/measure-siem-metrics.py`](../scenarios/measure-siem-metrics.py) çalıştırılarak aşağıdaki nicel metrikler kayıt altına alınır:

1. **Saniyedeki Olay Sayısı (EPS - Events Per Second):**
   - Elasticsearch `date_histogram` (`fixed_interval: 1s`) kovaları üzerinden aktif test penceresindeki **Ortalama EPS** ve **Tepe (Maksimum) EPS**.
2. **Uçtan Uca Log Ulaşma Gecikmesi (`metrics.ingest_lag_ms`):**
   - Olayın kaynakta üretildiği zaman (`@timestamp`) ile Logstash'e girdiği zaman (`event.ingested`) arasındaki farkın **Ortalama**, **Medyan (P50)**, **P95** ve **Maksimum** milisaniye değerleri.
3. **Ağ Performans Etkisi (`iperf3`):**
   - Normal koşulda (`Baseline`), Suricata **IDS** modunda ve yoğun paket yükü altında aktarım hızı (**Mbps**), yeniden iletim (**Retransmits**) ve gecikme (**RTT ms**).
4. **Kayıp ve Yakalama Oranı (%):**
   - Üretilen kontrollü test olayı sayısına karşılık Elasticsearch'te indekslenen kayıt oranı ($\text{Yakalama Oranı} = \frac{N_{\text{ES}}}{N_{\text{Üretilen}}} \times 100$).

---

## 6.3 Kanıt Toplama Komutları

- **Paket Yakalama (`pcap` kanıtı):**
  ```bash
  sudo tcpdump -i enp0s3 -nn -s 0 -c 500 -w S1_port_scan.pcap
  ```
- **Wireshark / TShark Doğrulaması (Windows Ana Makine):**
  ```powershell
  & "C:\Program Files\Wireshark\tshark.exe" -r evidence\pcap\S1_port_scan.pcap -q -z io,phs
  ```
- **SIEM Sayısal Ölçüm Çıktısı (`siem01`):**
  ```bash
  python3 measure-siem-metrics.py --password "<MASKELENMIS_PAROLA>" --window "now-30m" > S6_eps_latency.md
  ```
