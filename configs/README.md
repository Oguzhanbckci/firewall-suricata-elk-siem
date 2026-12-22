# Yapılandırma Dosyaları (`configs/`)

Bu dizin hem **4 sanal makineli VirtualBox laboratuvarının (`fw01`, `siem01`, `web01`, `kali01`)** orijinal yapılandırmalarını hem de güvenlik duvarı `.conf` kural dosyalarını barındırır.

| Dosya / Klasör | İçerik |
|---|---|
| [`../containers/firewall-suricata/iptables.conf`](../containers/firewall-suricata/iptables.conf) | 4 bölgeli güvenlik duvarı erişim kontrol listesi (ACL) ve DNAT kurallarının standart Linux `iptables-restore` biçimi |
| [`opnsense/pf-firewall-rules.conf`](opnsense/pf-firewall-rules.conf) | `fw01` (OPNsense 26.7) sanal makinesi üzerinden alınan `pf` paket filtresi ve DNAT kuralları |
| [`opnsense/configure-fw01.php`](opnsense/configure-fw01.php) | OPNsense arayüz, DNAT (`80`, `2222→22`), ACL, Suricata `8.0.6` ve `syslog-ng` (`5514/5515`) otomatik kurulum betiği |
| [`opnsense/config-masked.xml`](opnsense/config-masked.xml) | Parola ve anahtarları `<MASKELENMIS_PAROLA>` olarak gizlenmiş tam OPNsense sistem yedeği |
| [`elk/`](elk/) | Sanal makine (`siem01`) ELK Docker Compose, Logstash `security-logs.conf` ECS boru hattı, Elasticsearch şablonu ve `provision-kibana.py` |
| [`web01/`](web01/) | DMZ hedef sunucusu (`172.16.20.10`) DVWA kurulumu, EICAR test dosyası ve `50-siem-rsyslog.conf` (`UDP 5516`) |
| [`virtualbox/01-lab-kurulum.ps1`](virtualbox/01-lab-kurulum.ps1) | İzole VirtualBox ağlarını (`lab-lan`, `lab-dmz`, `lab-attack`) ve 4 sanal makineyi oluşturan PowerShell betiği |

> Kök dizindeki konteyner mimarisi için ayrıca [`../docker-compose.yml`](../docker-compose.yml) ve [`../containers/`](../containers/) klasörüne bakınız.
