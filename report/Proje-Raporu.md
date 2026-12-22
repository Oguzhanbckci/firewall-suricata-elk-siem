# FIREWALL + SURICATA + ELK İLE MERKEZİ LOG ANALİZİ

**T.C. Kastamonu Üniversitesi — Mühendislik ve Mimarlık Fakültesi — Bilgisayar Mühendisliği Bölümü**  
**Ders:** Ağ ve Bilgi Güvenliği — Araştırma Projesi Raporu  
**Hazırlayan:** Oğuzhan BIÇAKCI (Öğrenci No: `234410084`)  
**Ders Sorumlusu Öğretim Üyesi:** Dr. Öğr. Üyesi Ahmet Nusret ÖZALP  
**Tarih:** Kastamonu – Aralık 2026  

---

## ÖZET

Kurumsal bilgisayar ağlarında güvenlik duvarı, saldırı tespit sistemi ve hedef sunucu kayıtlarının birbirinden kopuk arayüzlerde ayrı ayrı izlenmesi olay müdahale süresini uzatmakta ve çok katmanlı saldırıların bütünleşik olarak görülmesini zorlaştırmaktadır. Bu çalışmada OPNsense 26.7, Suricata 8.0.6 ve Elastic Stack 8.17.2 bileşenleri kullanılarak tek panelden saldırı görünürlüğü sağlayan merkezi bir log analizi ve erken uyarı mimarisi sıfırdan tasarlanmış, kurulmuş ve nicel olarak ölçülmüştür. İzole dört bölgeli sanal laboratuvarda paket filtresi, Suricata EVE JSON ve DMZ sunucu kayıtları üç ayrı UDP portundan Logstash aracılığıyla toplanarak Elastic Common Schema ortak alan şemasına dönüştürülmüştür. Ayrıca sanal makine yapılandırmaları (`pf.conf` ve `iptables.conf`) taşınabilir Docker konteyner mimarisiyle paketlenmiş; normal, zararlı ve yoğun trafikli paketlerin kural eşleşmelerini adım adım gösteren iki dilli (Türkçe/İngilizce) interaktif bir ağ simülasyonu geliştirilmiştir. Altı doğrulama senaryosunda toplam 4.735 güvenlik kaydı sıfır Syslog taşıma kaybıyla işlenmiş; tepe 750 olay/saniye hız, 463,3 milisaniye medyan gecikme ve yoğun yük altında %62,2 TCP aktarım düşüşü elde edilerek çok katmanlı saldırıların tek merkezden izlenebilirliği kanıtlanmıştır.

**Anahtar Kelimeler:** Merkezi Log Analizi, OPNsense ve iptables Güvenlik Duvarı, Suricata IDS, ELK Stack, İnteraktif Ağ Simülasyonu

---

## 1. GİRİŞ

Günümüz kurumsal bilgisayar ağlarında güvenlik duvarları (firewall), saldırı tespit sistemleri (IDS) ve uygulama sunucuları sürekli olarak yüksek hacimde olay kaydı (log) üretmektedir. Ancak bu kayıtların her bir bileşenin kendi yerel konsolunda, birbirinden farklı biçimlerde (CSV, JSON ve serbest metin) tutulması; güvenlik analistlerinin bir saldırı zincirinin başlangıç noktasından hedef sunucudaki etkisine kadar olan süreci tek seferde izlemesini güçleştirmektedir [1]. Merkezi log analizi ve güvenlik bilgi ve olay yönetimi (SIEM) yaklaşımları, dağıtık ağ bileşenlerinden gelen ham verileri tek bir platformda toplayıp ortak bir veri modeline dönüştürerek gerçek zamanlı korelasyon ve eşik tabanlı erken uyarı yeteneği kazandırır [1].

Bu projenin temel amacı; çevre güvenliği (OPNsense 26.7), derin paket inceleme tabanlı saldırı tespiti (Suricata 8.0.6 RELEASE) ve yalıtılmış DMZ hedef sunucu (OpenSSH ve DVWA web uygulaması) kayıtlarını merkezi bir ELK (Elasticsearch, Logstash, Kibana 8.17.2) yığınında birleştirerek tek panelden saldırı görünürlüğü sağlamaktır. Çalışma kapsamında tüm saldırı ve performans doğrulama testleri okul veya gerçek ağlara hiçbir trafik çıkmayacak şekilde yalıtılmış sanal anahtarlarda yürütülmüş, gerçek zararlı yazılım yerine standart ölçüm araçları ile zararsız EICAR test dizgesi kullanılmış ve yapılandırmadaki tüm parolalar güvenlik gereği maskelenmiştir.

Raporun ikinci bölümünde merkezi log analiziyle ilgili temel kavramlar ve alandaki mevcut yaklaşımlar açıklanmakta; üçüncü bölümde dört bölgeli laboratuvar mimarisi, üç portlu log akış tasarımı, ortak alan (ECS) şeması ve ölçüm yöntemi incelenmektedir. Dördüncü bölümde altı doğrulama senaryosundan elde edilen sayısal ölçüm bulguları ile sistemin güçlü ve zayıf yönleri değerlendirilmekte, beşinci bölümde ise ulaşılan temel sonuçlar sunulmaktadır.

---

## 2. KAVRAMSAL ÇERÇEVE VE LİTERATÜR

### 2.1. Temel Kavramlar
Durum denetimli güvenlik duvarları, ağ katmanı ve taşıma katmanı başlık bilgilerinin yanı sıra aktif oturum durumlarını izleyerek bölgeler arası erişim politikalarını uygular; OPNsense platformu bu filtreleme kararlarını `filterlog` biçiminde dışa aktarabilmektedir [2]. İmza ve kural tabanlı derin paket inceleme (DPI) gerçekleştiren Suricata ise ağ trafiğini çok iş parçacıklı mimariyle analiz ederek şüpheli uygulama yüklerini yapılandırılmış EVE JSON formatında üretir [3].

Farklı ağ cihazlarından üretilen olayların merkezi bir toplayıcıya standart biçimde taşınması için RFC 5424 ile tanımlanan Syslog protokolü yaygın olarak kullanılır [4]. Toplanan bu heterojen kayıtların aynı sorgu ve görselleştirmelerde birleştirilebilmesi ise Elastic Common Schema (ECS) gibi ortak bir alan adlandırma standardına normalizasyon yapılmasını gerektirir [5].

### 2.2. Alandaki Mevcut Çalışmalar
Açık kaynaklı merkezi log yönetimi alanında ELK Stack, Graylog ve Wazuh gibi çözümler öne çıkmaktadır [1], [5], [7]. Ağ tabanlı incelemede Snort ve Zeek'e kıyasla yerleşik çok iş parçacıklı motoru ve OPNsense ile bütünleşik yönetimi sayesinde Suricata düşük kurulum maliyetiyle yüksek görünürlük sunar [2], [3], [6]. Kibana ise görselleştirme panolarını ve Elasticsearch sorgusu tabanlı eşik uyarı kurallarını ücretsiz temel lisans altında tek arayüzde birleştirir [5].

Tablo 2.1'de görüldüğü gibi bu projede kullanılan OPNsense, Suricata ve ELK bileşimi, uç nokta ajanına bağımlı kalmadan ağ ve sunucu katmanı loglarını tek panelde korelasyona tabi tutma noktasında dengeli bir mimari sunmaktadır.

**Tablo 2.1. Merkezi Log Analizi ve Saldırı Tespit Teknolojilerinin Karşılaştırılması**

| Yaklaşım / Teknoloji | Öne Çıkan Özelliği | Sınırlılığı |
|---|---|---|
| OPNsense + Suricata [2], [3] | Yerleşik durum denetimli firewall, Hyperscan DPI ve doğrudan EVE Syslog aktarımı | PCAP IDS kipinde yüksek bant genişliğinde tampon düşümü yaşanabilir |
| ELK Stack (8.17.2) [5] | Logstash ile esnek ECS dönüşümü, Kibana panoları ve yerleşik eşik uyarıları | Tek düğümlü kurulumda bellek tüketimi yüksek ve yedeklilik sınırlıdır |
| Graylog / Wazuh [1], [7] | Graylog hazır GELF boru hattı; Wazuh ise ajan tabanlı güçlü HIDS/FIM sağlar | Çok bileşenli ajan dağıtımı ve haricî kural eşleme maliyeti gerektirir |

---

## 3. İNCELEME VE YÖNTEM

### 3.1. İzole Laboratuvar Mimarisi ve Güvenlik Kontrol Noktaları
Çalışma ortamı; 12 mantıksal işlemcili ve 32 GB RAM bellekli Windows ana makine üzerinde Oracle VirtualBox `7.2.22 r175245` ile oluşturulmuştur. Etik ağ yalıtımını güvence altına almak için dört ayrı ağ bölgesi tanımlanmıştır: yalnızca kurulum güncellemeleri için NAT kullanan `WAN` (`em0`), SIEM ve yönetici iş istasyonunun bulunduğu Host-Only `LAN` (`em1: 192.168.10.0/24`), dışa açık servislerin konumlandığı izole `DMZ` (`em2: 172.16.20.0/24`) ve saldırgan istemcisinin dışarıya hiçbir çıkışı olmaksızın bağlandığı izole `ATTACK` (`em3: 203.0.113.0/24`, RFC 5737 TEST-NET-3) [8].

Güvenli varsayılanlar ilkesi doğrultusunda OPNsense web arayüzü (443) ve SSH (22) erişimi yalnızca LAN arayüzüyle sınırlandırılmış, Elasticsearch servisi Docker içinde `127.0.0.1:9200` adresine kilitlenerek Kibana'nın en az yetkili `kibana_system` hesabıyla bağlanması sağlanmıştır. Kurulum yapılandırmaları tekrarlanabilir betiklerle otomatikleştirilmiş ve tüm parolalar `<MASKELENMIS_PAROLA>` olarak gizlenmiştir. Laboratuvar düğümleri Tablo 3.1'de, dört bölgeli ağ mimarisi ise Şekil 3.1'de gösterilmektedir.

**Tablo 3.1. Sanal Makineler, Yazılım Sürümleri ve Ağ Planı**

| Makine | Yazılım / Sürüm | Kaynak / Ağ | IPv4 ve Güvenlik Rolü |
|---|---|---|---|
| `fw01` | OPNsense 26.7 + Suricata 8.0.6 | 2 vCPU, 4 GB RAM · 4 NIC | `192.168.10.1` (LAN), `172.16.20.1` (DMZ), `203.0.113.1` (ATTACK); DNAT `80` ve `2222→22` |
| `siem01` | Ubuntu 26.04.1 LTS + ELK 8.17.2 | 4 vCPU, 8 GB RAM · `lab-lan` | `192.168.10.10`; Docker `29.1.3`, Logstash `5514–5516` UDP, Kibana `5601` |
| `web01` | Ubuntu 26.04.1 LTS + DVWA/SSH | 1 vCPU, 2 GB RAM · `lab-dmz` | `172.16.20.10`; OpenSSH `10.2p1`, EICAR (68 B), `iperf 3.20`, `rsyslog 5516` |
| `kali01` | Kali Linux 2026.3 (Test Araçları) | 2 vCPU, 4 GB RAM · `lab-attack` | `203.0.113.50`; `nmap 7.99`, `hydra 9.7`, `hping3 3.0.0-alpha-2`, `tcpreplay 4.5.4` |

*(Şekil 3.1 ve Şekil 3.2 tam çözünürlüklü PNG biçiminde `.docx` ve `.pdf` rapor dosyalarında gömülüdür.)*

### 3.2. Log Akış Hattı, ECS Şeması ve Ölçüm Yöntemi
Farklı yapıdaki kayıtların ayrıştırma hatasını ve gecikmesini en aza indirmek amacıyla üç ayrı UDP giriş portu tanımlanmıştır: OPNsense `filterlog` CSV kayıtları `5514`, Suricata EVE JSON alarmları `5515` ve `web01` OpenSSH ile DVWA Apache kayıtları ise `5516` portundan Logstash `8.17.2`'ye iletilir. Ubuntu 26.04 üzerindeki OpenSSH `10.2p1` sürümünün günlüklerini `sshd-session[PID]` etiketiyle yazması nedeniyle Logstash ayrıştırıcısı `sshd(?:-session)?` deseniyle uyarlanmış, Suricata 8.0 tarafında ise resmi `opnsense.test.rules` (`sid:7999999`) EICAR kuralı etkinleştirilmiştir [3], [9].

Her kayıt Logstash Ruby süzgeciyle `event.ingested` ve `@timestamp` farkı üzerinden milisaniye cinsinden `metrics.ingest_lag_ms` gecikme alanıyla zenginleştirilerek Tablo 3.2'deki ECS şemasına göre `logs-security-*` indeksine yazılır [5]. Tek panel görünürlüğü için 18 görselleştirmeden oluşan 4 Kibana panosu (`P1–P4`) ve 3 eşik tabanlı uyarı kuralı tanımlanmıştır. Sistem; ağ keşfi (`S1`), SSH doğrulama testi (`S2`), web HTTP DPI testleri (`S3`), yoğun trafik altında `iperf3` bant genişliği ölçümü (`S4`), EICAR tespiti (`S5`) [9] ve `tcpreplay` kapasite testi (`S6`) ile ölçülmüş, paketler Wireshark `5.0.0` ile doğrulanmıştır.

**Tablo 3.2. Üç Kaynak İçin Birleştirilmiş ECS Ortak Alan (Field) Şeması**

| ECS Alan Adı | OPNsense `filterlog` | Suricata `EVE JSON` | `web01` (`sshd-session` / Apache) |
|---|---|---|---|
| `event.dataset` | `opnsense.filterlog` | `suricata.eve` | `system.auth` / `apache.access` |
| `event.action` | `block`, `pass`, `rdr` | `allowed`, `blocked` | `ssh_login_failed`, `http_request` |
| `observer.type` / `zone` | `firewall` / `WAN..ATTACK` | `ids` / `ATTACK, DMZ` | `host` / `DMZ` |
| `source.ip` / `dest.port` | CSV `src_ip` / `dst_port` | `src_ip` / `dest_port` | İstemci IP / `22`, `80` |
| `rule.id` / `rule.name` | `tracker` / Firewall Policy | `signature_id` / `signature` | - |
| `metrics.ingest_lag_ms` | Ruby: `(ingested - @ts)*1000` | Aynı Ruby hesabı | Aynı Ruby hesabı |

### 3.3. İki Dilli İnteraktif Simülasyon ve Konteyner Paketleme
Sanal makineler üzerinde doğrulanan güvenlik duvarı kurallarının (`pf-firewall-rules.conf`) farklı sistemlerde tek komutla ayağa kaldırılabilmesi amacıyla tüm mimari kök dizindeki `docker-compose.yml` altında konteyner yapısına dönüştürülmüştür [10]. Konteyner güvenlik geçidi (`fw-suricata`), aynı dört bölgeli DNAT (`80→80`, `2222→22`) ve varsayılan-reddet erişim kontrol listelerini standart Linux `iptables.conf` biçiminde yüklemekte; Suricata ve `syslog-ng` ile Logstash'e gerçek zamanlı telemetri aktarmaktadır. Saldırı (`lab_attack`) ve DMZ (`lab_dmz`) köprü ağları `internal: true` bayrağıyla dış internetten tamamen yalıtılmış, `kibana-init` servisiyle de 4 pano ve 3 eşik kuralının otomatik yüklenmesi sağlanmıştır [10].

Ayrıca ağ güvenliği uzmanlığı olmayan kullanıcıların bile kural ve korelasyon mantığını sezgisel biçimde deneyimleyebilmesi için Türkçe ve İngilizce (`TR/EN`) iki dilli, web tabanlı bir interaktif paket simülasyonu (`simulation/index.html`) geliştirilmiştir. Kullanıcılar normal paketleri, zararlı paketleri (port tarama, yanal hareket, SSH kaba kuvvet, SQLi/XSS, 68 B EICAR) ve yüksek boyutlu/yoğun trafikli (`750 EPS`) paketleri sürükleyip bırakarak veya `Oynat (Play)` düğmesine basarak; `iptables.conf` ile `pf.conf` satır eşleşmelerini, ham Syslog'un ECS JSON belgesine dönüşümünü, `iperf3` bant genişliği düşüşünü ve Kibana eşik alarmlarını adım adım izleyebilmektedir (Şekil B.1 ve Şekil B.2).

---

## 4. BULGULAR VE DEĞERLENDİRME

16 Aralık 2026 tarihinde izole laboratuvarda yürütülen `S1–S6` senaryolarında Elasticsearch `logs-security-*` indeksine toplam **4.735 güvenlik kaydı** aktarılmıştır. Veri kümesi dağılımında `4.640` `opnsense.filterlog`, `35` `suricata.eve`, `35` `system.auth`, `14` `system.syslog` ve `11` `apache.access` kaydı yer almış; OPNsense `syslog-ng` istatistiklerinde her iki hedef port için `dropped` sayacı `0` olarak ölçülmüştür. Tüm senaryoların beklenen ve gerçekleşen sonuçları Tablo 4.1'de özetlenmiştir.

![Kibana P1 - SOC Tek Panel](../evidence/screenshots/03_kibana_P1_soc_overview.png)
**Şekil 4.1. Kibana P1 (SOC Tek Panel) üzerinden çapraz katmanlı olay korelasyonu**

**Tablo 4.1. S1–S6 Doğrulama Senaryoları Beklenen/Gerçekleşen Sonuçlar ve Sayısal Ölçümler**

| Kod | Senaryo ve Araç | Gerçekleşen Sayısal Sonuç | Kibana & PCAP Kanıtı |
|---|---|---|---|
| **S1** | Port Tarama (`nmap 7.99`, `top-ports 100`) | `99 filtered`, `80 open`; `148` `filterlog` (`145 block`); Uyarı Kuralı 1 tetiklendi (`119,9 sn`) | `P2` · `S1_port_scan.pcap` (`69` kare) |
| **S2** | SSH Denemesi (`hydra 9.7`, `2222→22`, 8 kez) | `56` olay (`29 auth`, tam `8` `ssh_login_failed`); Uyarı Kuralı 2 tetiklendi (`29,9 sn`) | `P1` · `S2_ssh_auth.pcap` (`100` kare) |
| **S3** | HTTP DPI (5 kategoride `curl` testi) | `34` olay (`4 suricata.eve`: SQLi, shell URI, passwd URI, XSS; `5 apache.access`) | `P3` · `S3_http_dpi.pcap` |
| **S4** | Trafik Yükü (`hping3` + `iperf 3.20 -t 10`) | `24,1 → 9,11 Mbits/sn` (**%62,2 düşüş**); `2.235` `ATTACK` olayı; Uyarı Kuralı 3 (`60,2 sn`) | `P4` · `S4_iperf3_baseline/load.txt` |
| **S5** | EICAR Testi (`curl /eicar.com.txt`, 68 B) | `em3` ve `em2` arayüzlerinden `2` adet `OPNsense test eicar virus` (`sid:7999999`) alarmı | `P3` · `S5_eicar.pcap` (`10`) |
| **S6** | PCAP Tekrar Oynatma (`tcpreplay 4.5.4`) | `260` paket (`50,19 pps`, `0` hata); toplam `4.735` log, ort. `9,34` / tepe `750 EPS` | `P4` · `S6_eps_latency.md` |

Ölçüm penceresinde aktif saniyelerde ortalama **9,34 EPS**, `S4` yükü altında tepe **750 EPS** işleme hızı; ortalama **507,4 ms**, medyan **463,3 ms** ve P95 **1.041,8 ms** uçtan uca ulaşma gecikmesi kaydedilmiştir. Eşik uyarı kurallarının üçü de `%100` başarıyla tetiklenmiştir.

### 4.1. Güçlü ve Zayıf Yönler
Sistemin güçlü yönü firewall, IDS ve hedef sunucu kayıtlarını ortak ECS alanlarına indirgeyerek tepe `750 EPS` hızında dahi Syslog kaybı vermeden tek panelden analiz sunmasıdır. Buna karşılık UDP Syslog'un teslim/TLS garantisi olmaması, çoklu-GB indirmelerde PCAP kullanıcı tamponunda gözlenen `%28,00` yakalama düşümü (S1–S6 testlerinde `%0,00`), pasif IDS kipi, HTTPS şifreli yük kısıtı ve tek düğümlü SIEM yapısı başlıca sınırlılıklardır.

### 4.2. Gelecekteki Gelişmeler
Gelecek çalışmalarda Netmap satır içi IPS kipine geçilmesi, OPNsense API üzerinden otomatik SOAR IP engellemesi, RFC 5425 TLS/TCP Syslog aktarımı ve DMZ sunucusuna Wazuh HIDS ajanı eklenmesi planlanmaktadır.

---

## 5. SONUÇ

Bu projede OPNsense 26.7, Suricata 8.0.6 ve ELK Stack 8.17.2 kullanılarak izole bir ağda merkezi log toplama, ECS normalizasyonu ve eşik tabanlı uyarı sistemi başarıyla kurulmuş ve altı kontrollü senaryo ile ölçülmüştür:
- Firewall, Suricata IDS ve DMZ sunucu kayıtları tek Elasticsearch kümesinde birleştirilerek tek panelden saldırı görünürlüğü sağlanmıştır.
- Ölçülen `4.735` log sıfır Syslog taşıma kaybıyla (tepe `750 EPS`, medyan `463,3 ms` gecikme) işlenmiş ve üç eşik kuralı da tam doğrulukla tetiklenmiştir.
- Yoğun paket yükü altında güvenlik incelemesinin TCP bant genişliğinde `%62,2` düşüşe yol açtığı ve yüksek hacimde PCAP yerine Netmap/AF_PACKET gerektiği nicel olarak saptanmıştır.
- Tüm yapılandırma taşınabilir Docker konteynerlerine (`docker-compose.yml` ve `iptables.conf`) dönüştürülmüş ve Türkçe/İngilizce interaktif paket simülasyonu ile görselleştirilmiştir.

Sonuç olarak heterojen güvenlik telemetrisinin standartlaştırılmış veri şemalarıyla tek merkezde toplanması, bilgisayar mühendisliği açısından ağ savunma sistemlerinin gözlemlenebilirliğini ve olay müdahale hızını doğrudan yükselten kritik bir yetkinliktir.

---

## KAYNAKLAR

1. [1] K. Kent ve M. Souppaya, *Guide to Computer Security Log Management (NIST SP 800-92)*. Gaithersburg, MD, ABD: NIST, 2006.
2. [2] Deciso B.V., "OPNsense 26.7 Documentation: Firewall, NAT and Remote Syslog," 2026. https://docs.opnsense.org/
3. [3] Open Information Security Foundation (OISF), "Suricata 8.0 User Guide and EVE JSON Output," 2026. https://docs.suricata.io/
4. [4] R. Gerhards, "The Syslog Protocol," IETF RFC 5424, 2009. https://datatracker.ietf.org/doc/html/rfc5424
5. [5] Elastic N.V., "Elastic Common Schema (ECS) 8.17 Reference & Elastic Stack Guide," 2025. https://www.elastic.co/guide/en/ecs/
6. [6] Proofpoint, "Emerging Threats Open (ET Open) Ruleset Documentation," 2026. https://rules.emergingthreats.net/
7. [7] Graylog Inc. ve Wazuh Inc., "Centralized Log Management and Host Intrusion Detection Architecture," 2025. https://documentation.wazuh.com/
8. [8] J. Arkko, M. Cotton ve L. Vegoda, "IPv4 Address Blocks Reserved for Documentation," IETF RFC 5737, 2010.
9. [9] EICAR, "Official Standard Anti-Malware Test File Specification," 2025. https://www.eicar.org/download-anti-malware-testfile/
10. [10] Docker Inc., "Docker Compose Specification and Isolated Bridge Networking Reference," 2026. https://docs.docker.com/compose/

---

## EKLER

- **Şekil A.1:** [P2 Firewall Trafiği](../evidence/screenshots/04_kibana_P2_firewall_traffic.png)
- **Şekil A.2:** [P3 Suricata IDS](../evidence/screenshots/05_kibana_P3_suricata_ids.png)
- **Şekil A.3:** [P4 Log Hattı Performansı](../evidence/screenshots/06_kibana_P4_pipeline_performance.png)
- **Şekil A.4:** [Kibana Eşik Uyarı Kuralları](../evidence/screenshots/07_kibana_alerts_rules.png)
- **Şekil B.1:** [İnteraktif Simülasyon (Türkçe — S3 Web DPI & iptables.conf)](../evidence/screenshots/08_simulation_tr.png)
- **Şekil B.2:** [İnteraktif Simülasyon (İngilizce — S4 750 EPS Yoğun Trafik Yükü)](../evidence/screenshots/09_simulation_en.png)
