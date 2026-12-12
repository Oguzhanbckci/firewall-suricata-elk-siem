# Kanıtlar

Her test senaryosu için toplanan kanıtlar bu klasörde saklanır.

| Klasör | İçerik |
|---|---|
| `logs/` | Senaryolara ait log çıktıları (Suricata alarmları, firewall logları, Logstash çıktıları) |
| `pcap/` | Senaryolar sırasında `tcpdump` ile alınmış küçük paket yakalamaları |
| `screenshots/` | Pano, uyarı ve yapılandırma ekran görüntüleri |
| `measurements/` | `iperf3`, `hping3` ve log gecikme ölçüm çıktıları |

Dosya adlandırma kuralı: `S<senaryo-no>_<kısa-açıklama>_<YYYYAAGG>.<uzantı>` (örnek: `S1_nmap-tarama_20261215.pcap`)
