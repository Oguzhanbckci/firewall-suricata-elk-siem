# 0. Gereksinimler ve Yazılım Sürümleri

## 0.1 Ana Makine

| Özellik | Değer | Öneri (ders yönergesi) |
|---|---|---|
| İşletim sistemi | Windows | - |
| İşlemci | Intel, 12 mantıksal işlemci | En az 4 çekirdek |
| RAM | 32 GB | En az 16 GB |
| Boş disk | 128,7 GB (C: sürücüsü) | Yaklaşık 100 GB |
| Donanım sanallaştırma (VT-x) | Etkin | Etkin olmalı |

## 0.2 Kullanılan Yazılımlar

Aşağıdaki tabloda laboratuvar ortamında kurulan ve doğrulanan tüm yazılımların kesin sürüm numaraları listelenmiştir (Etik Kural 3).

| Yazılım | Görev | Sürüm | Kaynak |
|---|---|---|---|
| Oracle VirtualBox (+ Extension Pack) | Sanallaştırma | 7.2.22 r175245 | https://www.virtualbox.org/wiki/Downloads |
| Wireshark (+ Npcap) | Paket analizi, pcap inceleme | 5.0.0 | https://www.wireshark.org/download.html |
| OPNsense | Firewall + Suricata IDS/IPS | 26.7 (amd64) | https://opnsense.org/download/ |
| Suricata | IDS/IPS (OPNsense içinde) | 8.0.6 RELEASE (ET Open) | OPNsense ile birlikte |
| Ubuntu Server | `siem01` ve `web01` işletim sistemi | 26.04.1 LTS (amd64) | https://ubuntu.com/download/server |
| Docker Engine + Compose | ELK ve DVWA konteynerleri | Docker 29.1.3 / Compose 2.40.3 | https://docs.docker.com/engine/install/ubuntu/ |
| Elasticsearch / Logstash / Kibana | Merkezi log analizi | 8.17.2 (Docker) | https://www.docker.elastic.co |
| DVWA | Kasıtlı açıklı web uygulaması (hedef) | vulnerables/web-dvwa | https://github.com/digininja/DVWA |
| Kali Linux (VirtualBox imajı) | Saldırgan VM | 2026.3 (amd64) | https://www.kali.org/get-kali/#kali-virtual-machines |
| nmap, hping3, hydra, iperf3, tcpdump, tcpreplay | Test ve ölçüm araçları | `nmap 7.99`, `hydra 9.7`, `hping3 3.0.0-alpha-2`, `tcpreplay 4.5.4`, `iperf 3.20` | Kali Linux ve Ubuntu depoları |
| 7-Zip | Sıkıştırılmış imajları açma | 26.02 (x64) | Ana makinede kurulu |
