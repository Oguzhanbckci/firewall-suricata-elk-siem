# İnteraktif İki Dilli (TR / EN) Firewall + Suricata + ELK Simülasyonu

**Hazırlayan:** Oğuzhan Bıçakcı (`234410084`)  
**Ders:** Ağ ve Bilgi Güvenliği — Kastamonu Üniversitesi Bilgisayar Mühendisliği

Bu klasör, laboratuvar ortamında kurulan **4 bölgeli güvenlik duvarı (`iptables.conf` / OPNsense `pf.conf`), Suricata 8.0.6 IDS ve merkezi ELK Stack 8.17.2 SIEM** mimarisinin herkes tarafından kolayca anlaşılabilmesi için geliştirilmiş **iki dilli (Türkçe & İngilizce)** görsel paket ve log akışı simülasyonunu içerir.

## Özellikler

- **İki Dil Desteği (`TR Türkçe` / `EN English`):** Sağ üstteki dil anahtarı ile tüm arayüz, kural açıklamaları, adım adım anlatıcı ve SIEM metrikleri anında Türkçe veya İngilizceye geçer.
- **3 Ana Paket Grubu + Sürükle-Bırak + Oynat (`Play`):**
  1. **Normal Paketler:** Standart HTTP (`GET /index.php`, DNAT `80→80`, Kural `A1 PASS`) ve güvenilir LAN yönetim trafiği (`Kibana :5601`, Kural `L1 PASS`).
  2. **Zararlı Paketler:**
     - **S1 — Nmap Port Tarama:** Kapalı portlara gönderilen paketlerin `A4 (Default-Deny)` kuralında düşürülmesi ve **Uyarı Kuralı 1 (`≥20 Block / 1 dk`)** tetiklemesi.
     - **LAN / SIEM Yanal Hareket Denemesi:** `ATTACK → LAN (:9200)` erişiminin `A3` izolasyon kuralıyla engellenmesi.
     - **S2 — SSH Kaba Kuvvet (Hydra):** `2222→22` DNAT üzerinden geçen hatalı girişlerin `web01` (`sshd-session`) tarafından reddedilip `UDP 5516` ile **Uyarı Kuralı 2 (`≥5 Başarısız SSH / 1 dk`)** üretmesi.
     - **S3 — HTTP SQLi / XSS Derin Paket İnceleme:** Port 80 açık olduğu için güvenlik duvarından geçen uygulama saldırısının **Suricata 8.0.6 DPI (`UDP 5515`)** tarafından yakalanması.
     - **S5 — EICAR 68B Test Dosyası:** Standart zararsız test dizgesinin `sid:7999999` (`OPNsense test eicar virus`) imzasıyla yakalanması.
  3. **Yüksek Boyutlu / Yoğun Trafik Paketi (`S4`):** `1480 B` / `750 EPS` yoğun paket akışı altında `iperf3` TCP bant genişliğinin **`24.10 Mbps → 9.11 Mbps` (`-%62,2`)** düşüşünün, `1041 ms` P95 gecikmesinin ve **Uyarı Kuralı 3 (`≥200 ATTACK Olayı / 1 dk`)** tetiklenmesinin görselleştirilmesi.
- **Özel Paket Üretici (Custom Packet Builder):** Kaynak bölge, hedef, protokol, port, yük ve trafik hızı seçilerek istenen kombinasyon sahnede test edilebilir.
- **Canlı `.conf` Eşleşmesi (`iptables.conf` & `OPNsense pf.conf`):** Sekmeler arasında geçiş yapılarak hem Linux konteyner `iptables.conf` hem de sanal makine `OPNsense pf.conf` kural satırlarının anlık eşleşmesi ve sayaçları izlenebilir.

## Çalıştırma Yöntemleri

1. **Doğrudan Tarayıcıda (Kurulumsuz):**  
   `simulation/index.html` dosyasına çift tıklayarak Chrome, Edge veya Firefox üzerinde doğrudan açabilirsiniz.
2. **Docker Konteyneri ile (`http://localhost:8080`):**  
   Proje kök dizininde `docker compose up -d simulation-ui` komutuyla ayağa kaldırabilirsiniz.
3. **GitHub Pages Üzerinden:**  
   Depodaki `.github/workflows/ci-and-pages.yml` iş akışı `simulation/` dizinini otomatik olarak yayınlar.
