# 2. Log Akış Mimarisi ve Alan (Field) Şeması

Bu belge, proje kapsamındaki **"Log akış mimarisi ve alan (field) şeması"** tasarım çıktısını tanımlar. Farklı formatlarda log üreten üç kaynağın (OPNsense `filterlog`, Suricata `EVE JSON` ve Ubuntu `web01` sistem/web logları) tek bir Kibana panelinden ve ortak uyarı kurallarıyla sorgulanabilmesi için tüm kayıtlar **ECS (Elastic Common Schema)** tabanlı ortak alan adlarına dönüştürülür.

---

## 2.1 Uçtan Uca Log Akış Mimarisi

```mermaid
flowchart TB
    subgraph FW["fw01 - OPNsense 26.7 (192.168.10.1)"]
        PF["Paket Filtresi (pf / filterlog)<br/>Format: Syslog + CSV"]
        SUR["Suricata IDS/IPS<br/>Format: Syslog + EVE JSON"]
    end

    subgraph DMZ["web01 - Ubuntu Hedef Sunucu (172.16.20.10)"]
        SSH["OpenSSH (auth.log)<br/>Format: Syslog Metin"]
        HTTP["DVWA / Apache Erişim Logu<br/>Format: Combined Log"]
    end

    subgraph SIEM["siem01 - ELK Sunucusu (192.168.10.10)"]
        subgraph LS["Logstash Ayrıştırma Katmanı"]
            IN1["UDP 5514 Girdisi<br/>(type: firewall)"]
            IN2["UDP 5515 Girdisi<br/>(type: suricata)"]
            IN3["UDP 5516 Girdisi<br/>(type: web_host)"]
            FLT["Filtreler: grok, csv, json,<br/>date, mutate (ECS Eşleme)"]
        end
        ES[("Elasticsearch<br/>logs-security-*")]
        KB["Kibana<br/>4 Pano + Eşik Tabanlı Uyarılar"]
    end

    PF -- "UDP 5514" --> IN1
    SUR -- "UDP 5515" --> IN2
    SSH -- "UDP 5516 (rsyslog)" --> IN3
    HTTP -- "UDP 5516 (rsyslog)" --> IN3
    IN1 & IN2 & IN3 --> FLT
    FLT -- "Normalize Edilmiş JSON (ECS)" --> ES
    ES --> KB
```

### Neden Üç Ayrı Port (5514 / 5515 / 5516)?
- Tek bir Syslog portunda tüm formatları regex ile tahmin etmeye çalışmak hem hata payını artırır hem de yüksek trafik altında (ör. SYN flood testinde) ayrıştırma gecikmesini yükseltir.
- Her log kaynağını ayrı UDP portundan almak, Logstash'in gelen paketin tipini anında bilmesini ve yalnızca ilgili ayrıştırıcıyı (`csv`, `json` veya `grok`) çalıştırmasını sağlar.

---

## 2.2 Ortak Alan (Field) Şeması (ECS Eşleme Tablosu)

Aşağıdaki tablo, üç farklı kaynaktan gelen ham alanların Elasticsearch içinde hangi ortak alan adına ve veri tipine dönüştürüldüğünü gösterir:

| Ortak Alan Adı (ECS) | Veri Tipi | Açıklama | OPNsense `filterlog` Karşılığı | Suricata `EVE JSON` Karşılığı | `web01` (`sshd` / Apache) Karşılığı |
|---|---|---|---|---|---|
| `@timestamp` | `date` | Olayın gerçekleştiği zaman (UTC, ISO8601) | Syslog zaman damgası | `timestamp` | Syslog / HTTP zaman damgası |
| `event.ingested` | `date` | Logstash'e ulaştığı zaman *(gecikme ölçümü için)* | `@metadata.ingest_time` | `@metadata.ingest_time` | `@metadata.ingest_time` |
| `event.module` | `keyword` | Kaynak modül adı | `"opnsense"` | `"suricata"` | `"system"` veya `"apache"` |
| `event.dataset` | `keyword` | Alt veri kümesi | `"opnsense.filterlog"` | `"suricata.eve"` | `"system.auth"` / `"apache.access"` |
| `event.kind` | `keyword` | Kayıt türü (`event` veya `alert`) | `"event"` | `event_type == "alert"` ise `"alert"`, aksi `"event"` | `"event"` |
| `event.category` | `keyword` | Güvenlik kategorisi | `"network"` | `"intrusion_detection"` / `"network"` | `"authentication"` / `"web"` |
| `event.action` | `keyword` | Uygulanan karar / eylem | `action` (`block`, `pass`) | `alert.action` (`allowed`, `blocked`) | `"ssh_login_failed"`, `"ssh_login_success"`, `"http_request"` |
| `event.severity` | `long` | Önem derecesi (1: Kritik/Yüksek – 4: Bilgi) | `block` → `3`, `pass` → `4` | `alert.severity` (`1`, `2`, `3`) | Başarısız giriş → `2`, normal → `4` |
| `observer.type` | `keyword` | Logu üreten güvenlik katmanı | `"firewall"` | `"ids"` | `"host"` |
| `observer.name` | `keyword` | Kaynak makine adı | `"fw01"` | `"fw01"` | `"web01"` |
| `observer.ingress.interface.name` | `keyword` | Paketin girdiği ağ arayüzü | `interface` (`em0`, `em1`, `em2`, `em3`) | `in_iface` | - |
| `network.zone` | `keyword` | Trafiğin geldiği bölge etiketi | Arayüzden türetilir (`WAN`, `LAN`, `DMZ`, `ATTACK`) | `in_iface` üzerinden türetilir | `"DMZ"` |
| `network.transport` | `keyword` | Taşıma protokolü (`tcp`, `udp`, `icmp`) | `proto_name` (küçük harf) | `proto` (küçük harf) | `"tcp"` |
| `network.direction` | `keyword` | Trafik yönü (`inbound`, `outbound`) | `direction` (`in` → `inbound`, `out` → `outbound`) | `direction` | `"inbound"` |
| `source.ip` | `ip` | Kaynak IPv4/IPv6 adresi | CSV `src_ip` | `src_ip` | SSH/HTTP istemci IP'si |
| `source.port` | `long` | Kaynak port numarası | CSV `src_port` | `src_port` | SSH kaynak portu |
| `destination.ip` | `ip` | Hedef IPv4/IPv6 adresi | CSV `dst_ip` | `dest_ip` | `172.16.20.10` |
| `destination.port` | `long` | Hedef port numarası | CSV `dst_port` | `dest_port` | `22` veya `80` |
| `rule.id` | `keyword` | Kural veya imza kimliği | Firewall `rulenr` / `tracker` | `alert.signature_id` (SID) | - |
| `rule.name` | `keyword` | Kural açıklaması veya saldırı imzası | Firewall `label` | `alert.signature` | - |
| `rule.category` | `keyword` | Saldırı sınıfı | `"Firewall Policy"` | `alert.category` | - |
| `user.name` | `keyword` | Hedeflenen kullanıcı adı | - | - | `sshd` denenen kullanıcı (`root`, `admin` vb.) |
| `http.request.method` | `keyword` | HTTP metodu (`GET`, `POST`) | - | `http.http_method` | Apache HTTP metodu |
| `url.original` | `keyword` | İstenen URL / saldırı yükü (payload) | - | `http.url` | Apache URL yolu |
| `http.response.status_code` | `long` | HTTP yanıt kodu (`200`, `403`, `404`, `500`) | - | `http.status` | Apache durum kodu |
| `metrics.ingest_lag_ms` | `long` | Uçtan uca log gecikmesi (`event.ingested - @timestamp`) | Logstash Ruby filtresi ile hesaplanır | Logstash Ruby filtresi ile hesaplanır | Logstash Ruby filtresi ile hesaplanır |

---

## 2.3 Ortak Şemanın Panolar ve Uyarılar İçin Sağladığı Avantajlar

1. **Tek Sorguyla Çapraz Korelasyon:** Örneğin `source.ip : "203.0.113.50"` sorgusu Kibana'da çalıştırıldığında saldırganın aynı zaman çizelgesi üzerinde;
   - Firewall'da hangi kapalı portlara takıldığı (`event.dataset: "opnsense.filterlog"`),
   - Açık olan 80/22 portlarından geçerken hangi Suricata imzalarını tetiklediği (`event.dataset: "suricata.eve"`),
   - Hedef sunucuda hangi kullanıcı adlarıyla oturum açmayı denediği (`event.dataset: "system.auth"`)
   **tek ekranda** alt alta görülür.
2. **Sayısal Performans Ölçümü:** `metrics.ingest_lag_ms` alanı sayesinde normal yükte ve `hping3` / `tcpreplay` yük testleri altında logların SIEM'e kaç milisaniyede ulaştığı doğrudan ölçülebilir.
3. **İndeks Yaşam Döngüsü ve Veri Tipleri:** `source.ip` ve `destination.ip` alanlarının `string` yerine `ip` tipinde tanımlanması CIDR bazlı bölge sorgularına (`source.ip: 203.0.113.0/24`) olanak tanır.
