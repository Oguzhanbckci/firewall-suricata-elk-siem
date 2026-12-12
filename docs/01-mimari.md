# 1. Mimari Tasarım

## 1.1 Tasarım Hedefleri

| Hedef | Tasarımdaki karşılığı |
|---|---|
| Tek panelden saldırı görünürlüğü | Tüm güvenlik logları tek bir Elasticsearch kümesinde, ortak alan şemasıyla toplanır; Kibana panoları bu veriyi birlikte gösterir |
| Bölgelere ayrılmış ağ (segmentasyon) | LAN, DMZ ve saldırgan (ATTACK) bölgeleri ayrı sanal ağlardadır; aralarındaki tüm trafik firewall'dan geçer |
| Varsayılan olarak reddet | Açıkça izin verilmeyen tüm trafik engellenir ve loglanır |
| Tekrarlanabilirlik | ELK, Docker Compose ile tek komutla kurulur; tüm yapılandırmalar bu repoda saklanır |
| Etik ve izolasyon | Saldırgan VM yalnızca iç ağdadır (`intnet`); gerçek ağa çıkışı yoktur |

## 1.2 Bileşenler

| Sanal makine | İşletim sistemi | vCPU | RAM | Disk | Görev |
|---|---|---|---|---|---|
| `fw01` | OPNsense | 2 | 4 GB | 20 GB | Firewall, NAT, Suricata IDS/IPS, Syslog gönderici |
| `siem01` | Ubuntu Server LTS + Docker | 4 | 8 GB | 60 GB | Elasticsearch, Logstash, Kibana |
| `web01` | Ubuntu Server LTS + Docker | 1 | 2 GB | 20 GB | DVWA web uygulaması, SSH, hedef sunucu |
| `kali01` | Kali Linux | 2 | 4 GB | (hazır imaj) | Saldırı ve ölçüm araçları (nmap, hping3, hydra, iperf3, tcpreplay) |

Toplam: 9 vCPU, 18 GB RAM. Ana makinede 32 GB RAM ve 12 mantıksal işlemci bulunduğundan bu dağılım rahatça çalışır.

## 1.3 IP Planı

| Bölge | VirtualBox ağ tipi / adı | Alt ağ | Ağ geçidi | Cihazlar |
|---|---|---|---|---|
| WAN (internet) | NAT | 10.0.2.0/24 (DHCP) | 10.0.2.2 | `fw01` WAN: 10.0.2.15 |
| LAN (yönetim + SIEM) | Host-only: `lab-lan` | 192.168.10.0/24 | 192.168.10.1 | `siem01`: 192.168.10.10, Windows host: 192.168.10.2 |
| DMZ (sunucular) | Internal: `lab-dmz` | 172.16.20.0/24 | 172.16.20.1 | `web01`: 172.16.20.10 |
| OPT1 – ATTACK (güvenilmeyen dış ağ simülasyonu) | Internal: `lab-attack` | 203.0.113.0/24 | 203.0.113.1 | `kali01`: 203.0.113.50 |

> **Not:** 203.0.113.0/24, RFC 5737 ile belgelendirme için ayrılmış (TEST-NET-3) bir aralıktır. Gerçek bir internet adresine denk gelmediği için saldırganın "dış dünyadan" geldiğini güvenli şekilde simüle eder.

## 1.4 Trafik Akışları ve Firewall Kuralları

| # | Kaynak → Hedef | Port / Protokol | Karar | Gerekçe |
|---|---|---|---|---|
| A1 | ATTACK → `fw01` 203.0.113.1:80 → DMZ `web01`:80 | TCP 80 (port yönlendirme) | İzin + Suricata denetimi | Dışarıya açık web servisi senaryosu |
| A2 | ATTACK → `fw01` 203.0.113.1:2222 → DMZ `web01`:22 | TCP 22 (port yönlendirme) | İzin + Suricata denetimi | Dışarıya açık SSH (kaba kuvvet senaryosu) |
| A3 | ATTACK → LAN | Tümü | **Engelle + logla** | Saldırgan iç ağa ulaşamamalı |
| A4 | ATTACK → diğer tüm hedefler | Tümü | **Engelle + logla** | Varsayılan olarak reddet |
| D1 | DMZ → `siem01`:5516 | UDP 5516 | İzin | Web sunucusu loglarının SIEM'e gönderilmesi |
| D2 | DMZ → LAN (diğer) | Tümü | **Engelle + logla** | DMZ ele geçirilirse iç ağa yayılmayı önler |
| D3 | DMZ → İnternet | TCP 80/443, UDP 53 | İzin | Paket güncellemeleri |
| L1 | LAN → Tümü | Tümü | İzin | Yönetim ağı |
| F1 | `fw01` → `siem01` | UDP 5514 (filterlog), UDP 5515 (Suricata) | İzin | Merkezi log toplama |

## 1.5 Güvenlik Kontrol Noktaları

| # | Kontrol noktası | Konum | Ne yapar |
|---|---|---|---|
| K1 | Durum denetimli (stateful) firewall | `fw01`, tüm arayüzler | Bölgeler arası erişimi kurallara göre kısıtlar, engellenen paketleri loglar |
| K2 | Suricata IDS/IPS | `fw01`, ATTACK ve WAN arayüzleri | İmza tabanlı saldırı tespiti (ET Open kuralları), EVE JSON alarmı üretir |
| K3 | Merkezi log toplama ve ayrıştırma | `siem01` Logstash | Logları ortak alan şemasına dönüştürür, zaman damgası ve kaynak bilgisini ekler |
| K4 | Eşik tabanlı uyarılar | `siem01` Kibana Alerting | Belirli bir sürede belirli sayıyı aşan olaylarda uyarı üretir |
| K5 | SIEM erişim güvenliği | `siem01` | Elasticsearch/Kibana parola korumalı; servisler yalnızca LAN'dan erişilebilir |

## 1.6 Log Akış Mimarisi

```mermaid
flowchart LR
    subgraph Kaynaklar
        FWL["OPNsense filterlog"]
        SUR["Suricata EVE JSON"]
        WEBL["web01 auth.log / Apache"]
    end
    subgraph SIEM["siem01 (Docker)"]
        LS["Logstash: girdi, ayrıştırma, ECS eşleme"]
        ES[("Elasticsearch: indeksler")]
        KB["Kibana: panolar + uyarılar"]
    end
    FWL -- "Syslog UDP 5514" --> LS
    SUR -- "Syslog UDP 5515" --> LS
    WEBL -- "Syslog UDP 5516" --> LS
    LS -- "logs-firewall-*, logs-suricata-*, logs-web-*" --> ES
    ES --> KB
    KB -- "Uyarı kayıtları" --> ES
```

## 1.7 Tasarım Gerekçeleri

- **OPNsense:** Suricata yerleşik olarak gelir; IDS ve IPS modu, ET Open kural setleri ve uzak Syslog hedefleri web arayüzünden yönetilebilir. Ayrı bir IDS sensörü kurma ihtiyacını ortadan kaldırır.
- **ELK (Graylog yerine):** Kibana hem pano hem de eşik tabanlı uyarı kurallarını (ücretsiz Basic lisansla) tek arayüzde sunar. Bu da "tek panel" hedefiyle doğrudan örtüşür.
- **Docker Compose:** Elasticsearch, Logstash ve Kibana sürümleri sabitlenir; ortam tek komutla yeniden kurulabilir. Bu da yapılandırmanın tekrarlanabilir olmasını sağlar.
- **LAN'ın host-only olması:** Windows ana makine, yönetici iş istasyonu olarak LAN'a dahil olur ve OPNsense ile Kibana arayüzlerine tarayıcıdan erişir. Bu ağ gerçek ağdan izoledir.
- **Saldırganın ayrı bir OPT arayüzünde olması:** Gerçek internete saldırı trafiği çıkmadan "dış saldırgan" senaryosu kurulur; tüm saldırı trafiği firewall ve Suricata'dan geçmek zorundadır.
- **Syslog (UDP):** OPNsense'in yerel olarak desteklediği, ek ajan gerektirmeyen standart bir yöntemdir. UDP'nin paket kaybı riski bir sınırlılık olarak raporda ölçülerek değerlendirilecektir.
