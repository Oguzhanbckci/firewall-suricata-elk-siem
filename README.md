# Firewall + Suricata + ELK ile Merkezi Log Analizi
### *(Centralized Log Analysis with Firewall + Suricata + ELK — Containerized & Interactive Simulation)*

**Kurum / Bölüm:** T.C. Kastamonu Üniversitesi — Mühendislik ve Mimarlık Fakültesi — Bilgisayar Mühendisliği  
**Ders:** Ağ ve Bilgi Güvenliği — Dönem Projesi  
**Hazırlayan:** Oğuzhan Bıçakcı (`234410084`)  
**Ders Sorumlusu:** Dr. Öğr. Üyesi Ahmet Nusret ÖZALP

---

## Proje Özeti (TR / EN)

- **TR:** Bu proje; güvenlik duvarı (**OPNsense `pf.conf` & Linux `iptables.conf`**), derin paket inceleme (**Suricata 8.0.6 IDS**) ve izole DMZ sunucusu (**DVWA + OpenSSH**) loglarını 3 ayrı UDP Syslog portundan (`5514/5515/5516`) merkezi **ELK Stack 8.17.2** üzerinde toplar, **ECS (Elastic Common Schema)** ortak alan şemasına dönüştürür ve **tek panelden saldırı görünürlüğü** sağlar. Proje hem **4 sanal makineli VirtualBox laboratuvar kanıtlarını**, hem **tek komutla çalışan Docker konteyner paketini (`docker-compose.yml`)**, hem de **iki dilli (Türkçe & İngilizce) interaktif paket/SIEM simülasyonunu (`simulation/`)** içerir.
- **EN:** End-to-end centralized security telemetry and SIEM correlation architecture combining a 4-zone stateful Firewall (`iptables.conf` & OPNsense `pf.conf`), Suricata 8.0.6 IDS, and Elastic Stack 8.17.2 (ECS normalization, 4 Kibana dashboards, 3 threshold alerts), packaged with turnkey **Docker Compose containers** and a **bilingual (TR/EN) drag-and-drop interactive packet & SIEM simulator**.

---

## 1. İki Dilli (TR / EN) İnteraktif Firewall & SIEM Simülasyonu (`simulation/`)

Ağ güvenliğine aşina olmayan bir kullanıcının bile paket filtreleme (ACL), DNAT port yönlendirme, Suricata derin paket inceleme (DPI), ham Syslog → ECS JSON dönüşümü ve Kibana eşik alarmlarını adım adım deneyimleyebilmesi için geliştirilmiştir:

- **Doğrudan Açılış (Kurulumsuz):** [`simulation/index.html`](simulation/index.html) dosyasını tarayıcıda açın (veya GitHub Pages üzerinden çalıştırın).
- **Dil Seçeneği:** Sağ üstten tek tıkla **`TR Türkçe`** ve **`EN English`** arasında geçiş yapın.
- **Paket Türleri (Sürükle-Bırak veya Seçip `▶ Oynat / Play`):**
  - **Normal Paketler:** Standart HTTP (`80→80` DNAT, Kural `A1 PASS`) ve güvenilir LAN Kibana yönetimi (`Kural L1 PASS`).
  - **Zararlı Paketler:** `S1` Nmap Port Tarama (`A4 DROP` → **Kural 1 Alarmı**), LAN/SIEM Yanal Hareket İhlali (`A3 DROP`), `S2` SSH Kaba Kuvvet (`2222→22` → `sshd-session` reddi → **Kural 2 Alarmı**), `S3` HTTP SQLi/XSS (`Suricata DPI sid:2006446`), `S5` 68-Bayt EICAR (`sid:7999999`).
  - **Yüksek Boyutlu / Yoğun Trafik Paketi (`S4`):** `1480 B` / `750 EPS` yoğun yük altında `iperf3` TCP bant genişliğinin **`24.10 → 9.11 Mbps (-%62,2)`** düşüşü ve **Kural 3 Alarmı (`≥200 ATTACK Olayı / 1 dk`)**.
  - **Özel Paket Üretici:** Kaynak bölge, hedef, protokol, port, içerik ve hız seçerek kendi paketinizi test edin.

![İnteraktif Simülasyon - Türkçe Görünüm](evidence/screenshots/08_simulation_tr.png)

<details>
<summary><strong>🇬🇧 Click to preview English Simulation UI (High-Traffic 750 EPS Scenario)</strong></summary>

![Interactive Simulation - English View](evidence/screenshots/09_simulation_en.png)

</details>

---

## 2. Docker Konteyner Mimarisi ile Tek Komutla Çalıştırma (`docker-compose.yml`)

Projenin tüm bileşenleri (Simülasyon + `iptables.conf` Güvenlik Geçidi + Suricata IDS + İzole DMZ Hedef Sunucu + Elasticsearch + Logstash + Kibana + Otomatik Pano/Kural Yükleyici) kök dizinde konteynerleştirilmiştir:

```bash
# 1. Ortam değişkeni dosyasını oluşturun (isteğe bağlı olarak ELASTIC_PASSWORD değerini güncelleyin)
cp .env.example .env

# 2. Tüm konteyner yığınını derleyip başlatın
docker compose up -d --build

# 3. (İsteğe Bağlı) İzole test ağında S1–S5 doğrulama trafiğini çalıştırıp Kibana'yı canlı loglarla doldurun
docker compose --profile test run --rm traffic-generator
```

| Konteyner Servisi | Adres / Port | Açıklama |
|---|---|---|
| `simulation-ui` | `http://localhost:8080` | İki dilli (TR/EN) interaktif paket ve SIEM simülasyonu (`nginx:alpine`) |
| `kibana` + `kibana-init` | `http://localhost:5601` | Otomatik yüklenen **4 SOC Panosu (`P1–P4`)** ve **3 Eşik Uyarı Kuralı** |
| `fw-suricata` | `lab_attack` / `lab_dmz` / `lab_lan` | [`containers/firewall-suricata/iptables.conf`](containers/firewall-suricata/iptables.conf) + Suricata + `syslog-ng` |
| `dmz-web` | `172.16.20.10` (İzole DMZ) | HTTP:80, 68B EICAR, SSH:22 doğrulama ve `UDP 5516` Syslog ileticisi |
| `logstash` | `UDP 5514, 5515, 5516` | [`configs/elk/logstash/pipeline/security-logs.conf`](configs/elk/logstash/pipeline/security-logs.conf) ECS ayrıştırıcı |
| `elasticsearch` | `127.0.0.1:9200` | Yalnızca yerel arayüze kilitli `logs-security-*` ECS veri dizini |

> Yalnızca interaktif simülasyon konteynerini hızlıca (~15 MB) çalıştırmak için: `docker compose up -d --build simulation-ui`

---

## 3. Güvenlik Duvarı (`.conf`) ve Sanal Makine Yapılandırma Dosyaları

Hem sanal makine (`fw01` OPNsense, `siem01`, `web01`, `kali01`) hem de Linux konteyner yapılandırmaları ayrı ayrı incelenebilir biçimde sunulmuştur:

- **Linux `iptables` Güvenlik Duvarı Kural Dosyası:** [`configs/iptables.conf`](configs/iptables.conf) ve [`containers/firewall-suricata/iptables.conf`](containers/firewall-suricata/iptables.conf)
- **OPNsense `pf` Paket Filtresi ve DNAT Kural Dosyası:** [`configs/opnsense/pf-firewall-rules.conf`](configs/opnsense/pf-firewall-rules.conf)
- **OPNsense Otomatik Kurulum Betiği ve Maskelenmiş XML:** [`configs/opnsense/configure-fw01.php`](configs/opnsense/configure-fw01.php) · [`configs/opnsense/config-masked.xml`](configs/opnsense/config-masked.xml)
- **Logstash 3-Portlu ECS Ayrıştırma Boru Hattı:** [`configs/elk/logstash/pipeline/security-logs.conf`](configs/elk/logstash/pipeline/security-logs.conf)
- **Kibana Pano ve Uyarı Kuralı Otomasyonu / NDJSON:** [`configs/elk/provision-kibana.py`](configs/elk/provision-kibana.py) · [`dashboards/kibana-tum-panolar.ndjson`](dashboards/kibana-tum-panolar.ndjson)

---

## 4. Laboratuvar Topolojisi

```mermaid
flowchart LR
    INET["İnternet (VirtualBox NAT)"] --- WAN
    subgraph FW["Güvenlik Geçidi: OPNsense / iptables.conf + Suricata 8.0.6"]
        WAN["WAN (em0)"]
        LANIF["LAN 192.168.10.1 (em1)"]
        DMZIF["DMZ 172.16.20.1 (em2)"]
        ATKIF["OPT1-ATTACK 203.0.113.1 (em3)"]
    end
    LANIF --- ELK["ELK SIEM Sunucusu 192.168.10.10"]
    LANIF --- HOST["Yönetici İstemci 192.168.10.2"]
    DMZIF --- WEB["DMZ Web Sunucusu (DVWA, SSH) 172.16.20.10"]
    ATKIF --- KALI["Kali Linux (İzole Test) 203.0.113.50"]
    FW -. "Syslog UDP 5514 (filterlog) & 5515 (Suricata EVE)" .-> ELK
    WEB -. "Syslog UDP 5516 (sshd-session & Apache)" .-> ELK
```

---

## 5. Klasör Yapısı ve Resmi Raporlar

| Klasör / Dosya | İçerik |
|---|---|
| [`simulation/`](simulation/) | İki dilli (`TR` / `EN`) interaktif paket, güvenlik duvarı ACL, Suricata DPI ve SIEM simülasyonu |
| [`docker-compose.yml`](docker-compose.yml) & [`containers/`](containers/) | Tek komutla çalışan tam konteyner mimarisi (`fw-suricata`, `dmz-web`, `traffic-generator`, ELK) |
| [`configs/`](configs/) | `iptables.conf`, `pf-firewall-rules.conf`, OPNsense, ELK, `web01` ve VirtualBox kurulum betikleri |
| [`dashboards/`](dashboards/) | 4 Kibana panosu ve 18 görselleştirmenin dışa aktarılmış `.ndjson` paketi |
| [`scenarios/`](scenarios/) | `S1–S6` doğrulama senaryoları ve EPS/gecikme ölçüm betiği (`measure-siem-metrics.py`) |
| [`evidence/`](evidence/) | Canlı sanal laboratuvar kanıtları: `.pcap` dosyaları, SIEM JSON logları, `iperf3` ölçümleri, ekran görüntüleri |
| [`report/`](report/) | Kastamonu Üniversitesi resmi proje raporu ([`BMG_Oguzhan_Bicakci_234410084_MerkeziLogAnalizi.pdf`](report/BMG_Oguzhan_Bicakci_234410084_MerkeziLogAnalizi.pdf) ve `.docx`) |
| [`demo/`](demo/) | 10 dakikalık canlı/konteyner/simülasyon demo akışı ve soru-cevap rehberi |

---

## 6. Etik Kurallar

1. Tüm saldırı ve tarama testleri **yalnızca dış ağa kapalı izole sanal ağlarda** (`intnet` ve Docker `internal: true`) yürütülür; okul veya gerçek ağlara trafik çıkmaz.
2. Gerçek zararlı yazılım çalıştırılmaz; yalnızca standart test araçları, kontrollü paket üreteçleri ve **68-bayt EICAR** standart test dosyası kullanılır.
3. Raporda yazılım sürümleri ve test tarihleri açıkça belirtilir; tüm gerçek parolalar ve anahtarlar maskelenir.
