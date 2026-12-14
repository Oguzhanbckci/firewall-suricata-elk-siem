# 5. ELK SIEM (`siem01`) ve DMZ Hedef Sunucu (`web01`) Kurulumu

Bu belge, merkezi log sunucusu **`siem01` (`192.168.10.10`)** ve DMZ hedef sunucusu **`web01` (`172.16.20.10`)** üzerindeki tüm yapılandırmaları, tekrarlanabilir otomasyon betiklerini ve güvenli varsayılan tercihlerini açıklar.

---

## 5.1 Ubuntu Server 26.04.1 Ağ Yapılandırması (`netplan`)

| Makine | Arayüz | Statik IPv4 | Ağ Geçidi (OPNsense) | DNS |
|---|---|---|---|---|
| `siem01` | `enp0s3` | `192.168.10.10/24` | `192.168.10.1` | `192.168.10.1`, `1.1.1.1` |
| `web01` | `enp0s3` | `172.16.20.10/24` | `172.16.20.1` | `172.16.20.1`, `1.1.1.1` |

---

## 5.2 `siem01` (ELK Stack) Güvenli Varsayılanlar ve Ayar Gerekçeleri

Kurulum [`configs/elk/setup-siem01.sh`](../configs/elk/setup-siem01.sh) betiğiyle tek komutta gerçekleştirilir:

1. **Elasticsearch Doğrudan Dış Erişime Kapalı (`127.0.0.1:9200:9200`):**
   - `docker-compose.yml` içerisinde `9200` portu tüm ağa (`0.0.0.0`) değil yalnızca yerel geri döngü arayüzüne (`127.0.0.1`) bağlanmıştır. Ağ üzerindeki istemciler veritabanına doğrudan sorgu atamaz; yalnızca `xpack.security.enabled=true` kimlik doğrulaması açık olan **Kibana (`5601`)** üzerinden erişebilir.
2. **Ayrılmış En Az Ayrıcalıklı Servis Hesabı (`kibana_system`):**
   - Kibana, Elasticsearch'e tam yetkili `elastic` süper kullanıcısı yerine yalnızca kendi sistem indekslerini yönetebilen yerleşik `kibana_system` rolüyle bağlanır.
3. **Bellek Kilitleme ve JVM Sınırları (`ES_JAVA_OPTS=-Xms3g -Xmx3g`, `LS_JAVA_OPTS=-Xms1g -Xmx1g`):**
   - 8 GB RAM'li `siem01` üzerinde JVM yığın boyutu başlangıç ve üst sınırda sabitlenerek bellek parçalanması (GC duraksamaları) ve yüksek EPS altında paket düşmesi önlenir.
4. **Önceden Tanımlı İndeks Şablonu (`index-template.json`):**
   - Dinamik alan tahmini yerine `source.ip` ve `destination.ip` alanları açıkça `ip`, sayısal metrikler `long` ve kategorik alanlar `keyword` tipinde sabitlenmiştir.
5. **Parola Maskeleme (Etik Kural 3):**
   - Gerçek parolalar yalnızca sunucu üzerindeki `chmod 600 .env` dosyasında tutulur; Git deposuna yalnızca maskelenmiş `.env.example` dahil edilir.

---

## 5.3 `web01` (DMZ Sunucusu) Yapılandırma Gerekçeleri

Kurulum [`configs/web01/setup-web01.sh`](../configs/web01/setup-web01.sh) betiğiyle gerçekleştirilir:

1. **DVWA Konteyner Log Yönlendirmesi (`logging: driver: syslog`):**
   - Docker `syslog` sürücüsü sayesinde Apache erişim ve hata kayıtları diskte bekletilmeden gerçek zamanlı olarak `udp://192.168.10.10:5516` adresine (`siem01`) iletilir.
2. **SSH Kimlik Doğrulama Logları (`/etc/rsyslog.d/50-siem.conf`):**
   - `auth,authpriv.* @192.168.10.10:5516` kuralı ile `hydra` veya el ile yapılan başarısız SSH giriş denemeleri (`Failed password`) saniyesi saniyesine SIEM'e düşer ve **Eşik Uyarı Kuralı 2**'yi besler.
3. **EICAR Standart Test Dosyası (`/eicar.com.txt`):**
   - Ders yönergesi Etik Kural 2'ye uygun olarak gerçek zararlı yazılım yerine standart 68 baytlık EICAR test dizgesi web kök dizinine yerleştirilmiştir. `kali01` bu dosyayı HTTP üzerinden indirdiğinde Suricata imza tabanlı tespit üretir.
4. **`iperf3` Ölçüm Servisi (`iperf3-lab.service`):**
   - Senaryo 4'te normal durumda ve `hping3` SYN flood saldırısı altında firewall/IDS üzerinden geçen gerçek TCP bant genişliğini sayısal olarak (Mbps) ölçmek için arka planda hazır bekler.
