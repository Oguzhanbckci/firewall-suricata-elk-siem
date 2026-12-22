# Konteyner Mimarisi (`containers/` & Kök `docker-compose.yml`)

Bu klasör, VirtualBox üzerinde 4 sanal makine (`fw01`, `siem01`, `web01`, `kali01`) ile gerçekleştirilen merkezi log analizi laboratuvarının **GitHub üzerinden tek komutla çalıştırılabilir ve incelenebilir Docker konteyner paketini** içerir.

## Konteyner Servisleri ve Yapılandırma Dosyaları

| Servis / Klasör | Rolü | Temel Yapılandırma Dosyaları |
|---|---|---|
| `simulation-ui` (`../simulation/Dockerfile`) | İki dilli (TR/EN) interaktif paket, ACL, DPI ve SIEM simülasyonu (`:8080`) | `simulation/index.html`, `simulation/app.js` |
| `fw-suricata` (`firewall-suricata/`) | Linux `iptables.conf` paket filtresi/DNAT, Suricata IDS ve `syslog-ng` (`UDP 5514/5515`) | `iptables.conf`, `suricata.yaml`, `rules/local.rules`, `syslog-ng.conf` |
| `dmz-web` (`dmz-web/`) | İzole DMZ hedef sunucusu (`172.16.20.10`: HTTP 80, 68B EICAR, SSH 22 test, `UDP 5516` Syslog) | `app.py`, `Dockerfile` |
| `elasticsearch` + `es-init` | Merkezi ECS log indeksleme (`127.0.0.1:9200` kilitli) ve şablon kurulumu | `configs/elk/elasticsearch/index-template.json` |
| `logstash` | 3 portlu (`UDP 5514/5515/5516`) Syslog toplama ve ECS normalizasyonu | `configs/elk/logstash/pipeline/security-logs.conf` |
| `kibana` + `kibana-init` | 4 pano (`P1–P4`) ve 3 eşik tabanlı uyarı kuralının otomatik yüklenmesi (`:5601`) | `configs/elk/provision-kibana.py` |
| `traffic-generator` (`traffic-generator/`) | İzole `lab_attack` (`internal: true`) ağında S1–S5 doğrulama trafiği üretimi | `run-scenarios.py`, `Dockerfile` |

## Hızlı Çalıştırma Komutları

```bash
# 1. Ortam değişkenlerini hazırlayın (isteğe bağlı olarak parolayı güncelleyin)
cp .env.example .env

# 2. Tüm konteyner yığınını (Simülasyon + Firewall/Suricata + DMZ + ELK + Otomatik Pano Yükleyici) başlatın
docker compose up -d --build

# 3. Yalnızca interaktif simülasyonu hafif modda açmak isterseniz (~15 MB, <3 saniye):
docker compose up -d --build simulation-ui

# 4. İzole S1–S5 güvenlik doğrulama senaryolarını çalıştırıp Kibana'yı canlı verilerle doldurun:
docker compose --profile test run --rm traffic-generator
```

> **Etik İzolasyon Notu:** `docker-compose.yml` içerisinde saldırı/test ağı (`lab_attack: 203.0.113.0/24`) ve DMZ ağı (`lab_dmz: 172.16.20.0/24`) `internal: true` olarak tanımlanmıştır; konteynerlerden dış internete veya yerel kampüs/ev ağına hiçbir paket çıkamaz.
