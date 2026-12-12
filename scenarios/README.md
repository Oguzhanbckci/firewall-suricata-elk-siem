# Test ve Saldırı Senaryoları

Tüm senaryolar yalnızca izole laboratuvar ağında (`lab-attack`, `lab-dmz`, `lab-lan`) uygulanır.

| # | Senaryo | Araç | Beklenen tespit | Beklenen uyarı |
|---|---|---|---|---|
| S1 | Port tarama | `nmap` | Suricata tarama imzaları + firewall engelleme logları | Uyarı 1: Port tarama eşiği |
| S2 | SSH kaba kuvvet | `hydra` | `web01` başarısız giriş logları + Suricata SSH imzaları | Uyarı 2: Kaba kuvvet eşiği |
| S3 | Web saldırısı (SQL Injection / XSS) | `curl`, `sqlmap` (DVWA'ya karşı) | Suricata web saldırısı imzaları | - |
| S4 | SYN flood ve performans etkisi | `hping3`, `iperf3` | Suricata/firewall olayları, bant genişliği düşüşü | - |
| S5 | EICAR test dosyası indirme | `curl` | Suricata EICAR imzası | - |
| S6 | Log hattı performansı (EPS ve gecikme) | `tcpreplay` | Saniyedeki olay sayısı ve uçtan uca gecikme ölçümü | - |

Her senaryonun ayrıntılı komutları ve beklenen/gerçekleşen sonuç tablosu bu klasördeki ayrı dosyalarda yer alacaktır.
