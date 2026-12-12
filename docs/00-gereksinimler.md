# 0. Gereksinimler ve Yazılım Sürümleri

## 0.1 Ana Makine

| Özellik | Değer | Öneri (ders yönergesi) |
|---|---|---|
| İşletim sistemi | Windows | - |
| İşlemci | Intel, 12 mantıksal işlemci | En az 4 çekirdek |
| RAM | 32 GB | En az 16 GB |
| Boş disk | (kurulumda doldurulacak) | Yaklaşık 100 GB |
| Donanım sanallaştırma (VT-x) | (kurulumda doldurulacak) | Etkin olmalı |

## 0.2 Kullanılan Yazılımlar

Sürümler kurulum sırasında doldurulacaktır (Etik kural 3: raporda sürüm numaraları belirtilir).

| Yazılım | Görev | Sürüm | Kaynak |
|---|---|---|---|
| Oracle VirtualBox | Sanallaştırma | | https://www.virtualbox.org/wiki/Downloads |
| Wireshark (+ Npcap) | Paket analizi, pcap inceleme | | https://www.wireshark.org/download.html |
| OPNsense | Firewall + Suricata IDS/IPS | | https://opnsense.org/download/ |
| Suricata | IDS/IPS (OPNsense içinde) | | OPNsense ile birlikte |
| Ubuntu Server LTS | `siem01` ve `web01` işletim sistemi | | https://ubuntu.com/download/server |
| Docker Engine + Compose | ELK ve DVWA konteynerleri | | https://docs.docker.com/engine/install/ubuntu/ |
| Elasticsearch / Logstash / Kibana | Merkezi log analizi | | https://www.docker.elastic.co |
| DVWA | Kasıtlı açıklı web uygulaması (hedef) | | https://github.com/digininja/DVWA |
| Kali Linux (VirtualBox imajı) | Saldırgan VM | | https://www.kali.org/get-kali/#kali-virtual-machines |
| nmap, hping3, hydra, iperf3, tcpdump, tcpreplay | Test ve ölçüm araçları | | Kali Linux ile birlikte |
| 7-Zip | Sıkıştırılmış imajları açma | | Ana makinede kurulu |
