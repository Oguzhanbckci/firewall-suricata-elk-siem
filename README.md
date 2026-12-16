# Firewall + Suricata + ELK ile Merkezi Log Analizi

**Ders:** Ağ ve Bilgi Güvenliği — Dönem Projesi
**Hazırlayan:** Oğuzhan Bıçakcı

## Amaç

Firewall (OPNsense) ve IDS/IPS (Suricata) loglarını Syslog ile merkezi bir ELK (Elasticsearch, Logstash, Kibana) sunucusunda toplamak, ortak bir alan şemasına göre ayrıştırmak ve **tek panelden saldırı görünürlüğü** sağlamak.

## Kapsam

| Başlık | İçerik |
|---|---|
| Log toplama | OPNsense firewall (filterlog) ve Suricata EVE logları → Syslog → Logstash |
| Ayrıştırma | Logstash ile ayrıştırma; ECS (Elastic Common Schema) tabanlı alan şeması |
| Görselleştirme | En az 3 Kibana panosu |
| Uyarı | En az 2 eşik tabanlı uyarı kuralı |
| Laboratuvar | İzole sanal ağda saldırı senaryoları ve panodan olay izleme |

## Laboratuvar Topolojisi (Özet)

```mermaid
flowchart LR
    INET["İnternet (VirtualBox NAT)"] --- WAN
    subgraph FW["OPNsense Firewall + Suricata"]
        WAN["WAN"]
        LANIF["LAN 192.168.10.1"]
        DMZIF["DMZ 172.16.20.1"]
        ATKIF["OPT1-ATTACK 203.0.113.1"]
    end
    LANIF --- ELK["ELK Sunucusu 192.168.10.10"]
    LANIF --- HOST["Yönetici (Windows host) 192.168.10.2"]
    DMZIF --- WEB["Web Sunucusu (DVWA, SSH) 172.16.20.10"]
    ATKIF --- KALI["Kali Linux (saldırgan) 203.0.113.50"]
    FW -. "Syslog UDP 5514/5515" .-> ELK
    WEB -. "Syslog UDP 5516" .-> ELK
```

Ayrıntılı mimari, IP planı, trafik akışları ve güvenlik kontrol noktaları için: [docs/01-mimari.md](docs/01-mimari.md)

## Klasör Yapısı

| Klasör | İçerik |
|---|---|
| `docs/` | Mimari, alan şeması, kurulum adımları |
| `configs/` | OPNsense, ELK (Docker Compose, Logstash) ve web sunucusu yapılandırmaları |
| `dashboards/` | Kibana panolarının dışa aktarılmış (`.ndjson`) dosyaları |
| `scenarios/` | Saldırı/test senaryoları ve komutları |
| `evidence/` | Kanıtlar: loglar, pcap dosyaları, ekran görüntüleri, ölçüm çıktıları |
| `report/` | Proje raporu (6–8 sayfa) |
| `demo/` | 10 dakikalık demo akışı |

## İlerleme Durumu

- [x] Proje iskeleti ve mimari tasarım
- [x] Log akış mimarisi ve ortak alan (ECS) şeması
- [x] Sanallaştırma ortamı ve sanal ağlar (`fw01`, `siem01`, `web01`, `kali01`)
- [x] OPNsense + Suricata kurulumu (`fw01.lab.local`, 10 bölge kuralı, 2 NAT kuralı, Suricata 8.0.6, Syslog 5514/5515)
- [x] ELK kurulumu ve log ayrıştırma (`siem01` 8.17.2, ECS ayrıştırma)
- [x] Kibana panoları (4 pano: `kibana-tum-panolar.ndjson`)
- [x] Eşik tabanlı uyarı kuralları (3 kural)
- [x] Saldırı senaryoları ve ölçümler (6 senaryo, PCAP ve sayısal metrikler)
- [ ] Rapor ve demo

## Etik Kurallar

1. Tüm saldırı ve tarama testleri **yalnızca izole sanal ağda** yapılır; okul veya gerçek ağlara trafik çıkmaz.
2. Gerçek zararlı yazılım çalıştırılmaz; yalnızca standart test araçları, kontrollü paket üreteçleri ve **EICAR** test dosyası kullanılır.
3. Raporda yazılım sürümleri ve test tarihleri belirtilir; gerçek IP, parola ve lisans bilgileri maskelenir.
