# 6. Test Senaryoları, Sayısal Ölçüm Metodolojisi ve Kanıt Planı

Bu belge, değerlendirme kriterlerindeki **"En az 5 senaryo; beklenen/gerçekleşen tablo; sayısal ölçümler; kanıt (log, pcap, çıktı)"** gereksinimini karşılamak üzere izole laboratuvar ağında uygulanan **6 kontrollü doğrulama senaryosunu** tanımlar.

> **Etik Uyumluluk:** Tüm doğrulama trafikleri yalnızca `lab-attack` (`203.0.113.0/24`) ve `lab-dmz` (`172.16.20.0/24`) iç sanal anahtarlarında gerçekleştirilir; okul/ev ağına veya gerçek internete hiçbir test paketi çıkmaz.

---

## 6.1 Doğrulama Senaryoları ve Beklenen / Gerçekleşen Tablosu

| Kod | Senaryo Adı | Kullanılan Kontrollü Araç | Beklenen Firewall / IDS Tespiti | Beklenen SIEM Panosu & Uyarı | Gerçekleşen Sonuç | Kanıt Dosyaları |
|---|---|---|---|---|---|---|
| **S1** | Ağ Keşfi ve Port Tarama Doğrulaması | `nmap 7.99` (`-sS -Pn --top-ports 100 -T4 203.0.113.1`) | Kapalı portlarda OPNsense `filterlog` `block` kayıtları; açık portlarda görünürlük | **Pano 2** engellenen port grafiğinde artış + **Uyarı Kuralı 1** (`>=20 block / 1 dk`) tetiklenmesi | **Başarılı:** `99 filtered`, `80/tcp open`. SIEM'e `148` `filterlog` (`145` `block`, `2` `pass`, `1` `rdr`) düştü. **Uyarı Kuralı 1** tetiklendi (`new-instance` → `119,9 sn` aktif). | `evidence/pcap/S1_port_scan.pcap`<br/>`evidence/logs/S1_siem.json`<br/>`evidence/logs/03_kibana_alerts_history.json` |
| **S2** | SSH Kimlik Doğrulama Dayanıklılık Testi | `hydra 9.7` (`-l testkullanici`, 8 deneme, `TCP 2222 -> 22`) | `web01` `sshd-session` üzerinden `Failed password` logları (`UDP 5516`) | **Pano 1** başarısız SSH sayacında artış + **Uyarı Kuralı 2** (`>=5 başarısız giriş / 1 dk`) tetiklenmesi | **Başarılı:** `56` SIEM olayı (`29` `system.auth`, `27` `filterlog`; tam `8` adet `ssh_login_failed`). **Uyarı Kuralı 2** tetiklendi (`new-instance` → `29,9 sn` aktif). | `evidence/pcap/S2_ssh_auth.pcap`<br/>`evidence/logs/S2_auth.json`<br/>`evidence/logs/03_kibana_alerts_history.json` |
| **S3** | Web Uygulama Katmanı (HTTP) İmza Doğrulaması | `curl` (5 kontrollü HTTP test isteği: `Nikto`, `sqlmap`, XSS, `/etc/passwd`, `/bin/bash`) | Suricata DPI kurallarının (`ET WEB_SERVER`, `ET SCAN`) tetiklenmesi ve `url.original` alanı | **Pano 3** Suricata imza ve şüpheli URL tablolarında görünürlük | **Başarılı:** `34` SIEM olayı (`25` `filterlog`, `5` `apache.access`, `4` `suricata.eve`). 4 imza yakalandı: `ET SCAN Sqlmap`, `/bin/bash In URI`, `/etc/passwd`, `Script tag XSS`. | `evidence/pcap/S3_http_dpi.pcap`<br/>`evidence/logs/S3_suricata.json` |
| **S4** | Yoğun Trafik Yükü ve Bant Genişliği Etkisi | `hping3` (`-S -p 80 -i u8000 -c 1200`) + `iperf 3.20` (`-t 10`) | Yük altında `iperf3` throughput düşüşü ve yoğun olay kaydı | **Pano 1 & 4** olay hacmi sıçraması + **Uyarı Kuralı 3** (`>=200 olay / 1 dk`) tetiklenmesi | **Başarılı:** Temel hız `24,1 Mbits/sec` (alıcı `21,1`) → yük altında `9,11 Mbits/sec` (alıcı `7,01`, **%62,2 düşüş**). `2.235` `ATTACK` olayı işlendi; **Uyarı Kuralı 3** tetiklendi (`60,2 sn` aktif). | `evidence/measurements/S4_iperf3_baseline.txt`<br/>`evidence/measurements/S4_iperf3_load.txt`<br/>`evidence/pcap/S4_traffic_load.pcap`<br/>`evidence/logs/S4_load.json` |
| **S5** | Standart EICAR Test Dosyası Tespiti | `curl http://203.0.113.1/eicar.com.txt` (`68` bayt standart test dizgesi) | Suricata EICAR test imzasının (`sid:7999999`) tetiklenmesi | **Pano 3** üzerinde EICAR imzası ve hedef dosya URL kaydı | **Başarılı:** Resmi `opnsense.test.rules` (`sid:7999999`, `"OPNsense test eicar virus"`) etkinleştirildi; hem `em3` (`ATTACK`) hem `em2` (`DMZ`) arayüzlerinden `2` alarm SIEM'e düştü. | `evidence/pcap/S5_eicar.pcap`<br/>`evidence/logs/S5_eicar.json` |
| **S6** | PCAP Yeniden Oynatma ve Log Hattı Kapasite Ölçümü | `tcpreplay 4.5.4` (`--loop=5 --pps=50`) + `measure-siem-metrics.py` | Paket oynatma başarısı ve Elasticsearch toplam olay / EPS / gecikme ölçümü | **Pano 4** üzerinde tepe **EPS** ve **`metrics.ingest_lag_ms`** eğrisi | **Başarılı:** `260` paket (`50,19 pps`, `0` hata) oynatıldı. Toplam `4.735` log; ort. `9,34 EPS`, tepe **`750 EPS`**; ort. gecikme `507,4 ms`, P50 `463,3 ms`, P95 `1.041,8 ms`. `syslog-ng` `dropped: 0`. | `evidence/measurements/S6_tcpreplay_output.txt`<br/>`evidence/measurements/S6_eps_latency.md` |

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
