# 4. OPNsense 26.7 ve Suricata IDS/IPS Yapılandırması

Bu belge, `fw01` sanal makinesi üzerindeki **OPNsense 26.7** güvenlik duvarının kurulumunu, 4 ağ bölgesinin (WAN, LAN, DMZ, ATTACK) atanmasını, durum denetimli (stateful) erişim kurallarını, **Suricata IDS/IPS** etkinleştirmesini ve merkezi SIEM (`192.168.10.10`) yönlendirmesini adım adım açıklar.

---

## 4.1 Konsol Kurulumu ve Disk Yapılandırması

1. `fw01` ilk kez DVD ISO'dan açıldığında gelen `Press any key to start the configuration importer` ve `Press any key to start the manual interface assignment` geri sayımlarına **dokunulmaz** (otomatik geçmesi beklenir).
2. `login:` ekranı geldiğinde kurulum hesabıyla giriş yapılır:
   - **Kullanıcı adı:** `installer`
   - **Parola:** `opnsense` *(kurulum sihirbazı için varsayılan geçici hesap)*
3. Kurulum sihirbazı adımları:
   - **Keymap Selection:** `tr.kbd` (Türkçe Q) veya varsayılan `Continue with default keymap`
   - **Install:** `Install (UFS)` *(20 GB tek sanal disk üzerinde düşük RAM tüketimi için UFS tercih edilir; ZFS çoklu disk/yüksek RAM sistemler içindir)*
   - **Disk Seçimi:** `ada0 <VBOX HARDDISK 1.0> (20 GB)` seçilir, takas alanı (swap) önerisi onaylanır ve `YES` ile diske yazılır.
   - **Root Password:** Güçlü bir yönetici parolası belirlenir *(Etik Kural 3 gereği bu belgede `<MASKELENMIS_ROOT_PAROLASI>` olarak gösterilmiştir)*.
   - **Complete Install:** Kurulum bittiğinde sanal DVD (`OPNsense-26.7-dvd-amd64.iso`) çıkarılır ve sistem diskten yeniden başlatılır.

---

## 4.2 Ağ Arayüzleri ve IP Planının Uygulanması

OPNsense konsol menüsünde **1) Assign interfaces** ve **2) Set interface IP address** seçenekleriyle 4 ağ kartı aşağıdaki gibi eşlenir:

| VirtualBox Kartı | FreeBSD Arayüzü | OPNsense Rolü | IPv4 Yapılandırması | DHCP Sunucusu | Tasarım / Güvenlik Gerekçesi |
|---|---|---|---|---|---|
| NIC 1 (`NAT`) | `em0` | `WAN` | DHCP (`10.0.2.15/24`) | Kapalı | Kurulum sırasında Suricata ET Open kural güncellemesi ve Ubuntu paket kurulumları için dış bağlantı sağlar. |
| NIC 2 (`Host-Only`) | `em1` | `LAN` | Statik `192.168.10.1/24` | Kapalı | Yönetim (`192.168.10.2`) ve ELK SIEM (`192.168.10.10`) bölgesidir; statik adresleme ile yetkisiz cihaz katılımı zorlaştırılır. |
| NIC 3 (`intnet: lab-dmz`) | `em2` | `OPT1` → **`DMZ`** | Statik `172.16.20.1/24` | Kapalı | Dışarıya servis veren `web01` (`172.16.20.10`) sunucusunu iç yönetim ağından (LAN) yalıtır. |
| NIC 4 (`intnet: lab-attack`) | `em3` | `OPT2` → **`ATTACK`** | Statik `203.0.113.1/24` | Kapalı | `kali01` (`203.0.113.50`) saldırgan makinesinin bulunduğu güvenilmeyen dış ağ simülasyonudur. |

> **Önemli Ayar (`WAN` ve `ATTACK` Özel Ağ Engeli):** Laboratuvar ortamında WAN bacağı VirtualBox NAT (`10.0.2.0/24`) arkasında olduğu için **Interfaces → [WAN]** altında *"Block private networks"* kutusu kaldırılır; ancak üretim ortamlarında bu kutu dışarıdan sahte özel IP (IP spoofing) paketlerini engellemek için açık tutulmalıdır.

---

## 4.3 Web Arayüzü Güvenli Varsayılanları

Windows yönetici makinesinden (`192.168.10.2`) tarayıcı ile `https://192.168.10.1` adresine girilerek ilk kurulum sihirbazı tamamlanır:
- **Hostname / Domain:** `fw01.lab.local`
- **Time Server / Timezone:** `Europe/Istanbul` (Log korelasyonunda zaman bütünlüğü için NTP etkin)
- **SSH / Web GUI Dinleme Kısıtı (`System → Settings → Administration`):** Yönetim arayüzü (`HTTPS 443`) yalnızca **`LAN`** arayüzünde dinleyecek şekilde sınırlandırılır. Böylece `ATTACK` veya `DMZ` bölgesinden firewall yönetim paneline erişim yapılandırma düzeyinde kapatılır (*en az ayrıcalık ilkesi*).

---

## 4.4 Bölgeler Arası Firewall ve Port Yönlendirme (NAT) Kuralları

### A) Port Yönlendirme (`Firewall → NAT → Port Forward`)
Dış dünyayı simüle eden `ATTACK` ağından gelen taleplerin DMZ'deki hedef sunucuya kontrollü şekilde ulaşması ve bu sırada hem Firewall hem Suricata tarafından denetlenmesi için iki kural tanımlanır:

| Arayüz | Protokol | Hedef Adres | Hedef Port | Yönlendirilen IP (`web01`) | Yönlendirilen Port | Açıklama | Loglama |
|---|---|---|---|---|---|---|---|
| `ATTACK` | `TCP` | `ATTACK address` (`203.0.113.1`) | `80 (HTTP)` | `172.16.20.10` | `80` | `NAT-ATTACK-TO-DMZ-HTTP` | **Açık** |
| `ATTACK` | `TCP` | `ATTACK address` (`203.0.113.1`) | `2222` | `172.16.20.10` | `22 (SSH)` | `NAT-ATTACK-TO-DMZ-SSH` | **Açık** |

### B) Bölge Erişim Kuralları (`Firewall → Rules`)

1. **`ATTACK` Arayüzü Kuralları:**
   - NAT kurallarıyla otomatik oluşan `172.16.20.10:80` ve `172.16.20.10:22` geçiş kurallarında **`Log packets that are handled by this rule`** seçeneği **etkinleştirilir** (kabul edilen bağlantıların da görünür olması için).
   - Bunların altına açıkça **Block + Log** kuralı (`ATTACK net → any`) eklenir: `nmap` port taramasında kapalı portlara gelen tüm SYN paketleri engellenir ve `filterlog` üzerinden SIEM'e akar.
2. **`DMZ` Arayüzü Kuralları:**
   - **İzin 1:** `172.16.20.10` → `192.168.10.10` UDP `5516` (*yalnızca `web01` sunucusunun SIEM'e Syslog göndermesine izin verilir*).
   - **Engel 1 (Yanal Hareket Koruması):** `DMZ net` → `LAN net` **Tümü Engelle + Logla** (*`web01` ele geçirilse bile saldırgan `siem01` yönetim ağına sızamaz*).
   - **İzin 2:** `DMZ net` → `!LAN net` TCP `80, 443` ve UDP `53` (*Docker / Ubuntu paket kurulumu için internete çıkış*).
3. **`LAN` Arayüzü Kuralları:**
   - Yönetim ve SIEM ağı olduğu için `LAN net → any` geçişine izin verilir.

---

## 4.5 Suricata IDS/IPS Yapılandırması (`Services → Intrusion Detection → Administration`)

1. **Temel Ayarlar (`Settings` sekmesi):**
   - **Enabled:** İşaretli (`Açık`)
   - **IPS mode:** İlk aşamada tüm saldırı senaryolarının (SQLi, SSH Brute-Force, EICAR) hedefe kadar ulaşıp hem Suricata hem hedef sunucu loglarında çapraz kanıt üretmesi için **IDS modunda** (IPS kutusu boş) çalıştırılır; ardından engelleme doğrulaması için IPS modu test edilir.
   - **Pattern matcher:** `Hyperscan` (Çoklu imza eşleştirmede düşük CPU tüketimi sağlar).
   - **Interfaces:** **`ATTACK`** ve **`DMZ`** *(Saldırganın girdiği dış bacak ve DMZ hedef bacağı birlikte izlenir; böylece NAT öncesi dış IP `203.0.113.50` ve NAT sonrası hedef `172.16.20.10` eksiksiz yakalanır).*
   - **Home networks:** `192.168.10.0/24, 172.16.20.0/24`
2. **Kural Setleri (`Download` sekmesi):**
   - Ücretsiz ve güncel **Emerging Threats Open (`ET open/*`)** kurallarından özellikle şu kategoriler indirilir ve **Enable** yapılır:
     - `emerging-scan` (`nmap` port ve servis taramaları)
     - `emerging-web_server` ve `emerging-web_specific_apps` (`SQL Injection`, `XSS`, `DVWA` saldırıları)
     - `emerging-exploit`, `emerging-dos` (`hping3` flood desenleri)
     - `emerging-malware`, `emerging-info`, `emerging-policy` (**EICAR** test imzası ve şüpheli araç/User-Agent tespitleri)
   - **Download & Update Rules** düğmesiyle kurallar indirilir ve **Apply** ile Suricata servisi başlatılır.

---

## 4.6 Merkezi SIEM'e Uzak Syslog Gönderimi (`System → Settings → Logging`)

OPNsense, yerleşik `syslog-ng` altyapısıyla farklı uygulamaların loglarını ayrı hedef portlara gönderebilir (**Remote** sekmesi → `+` düğmesi):

| # | Enabled | Transport | Applications | Levels | Hostname | Port | RFC 5424 | Açıklama |
|---|---|---|---|---|---|---|---|---|
| 1 | Açık | `UDP(4)` | `filterlog` | Tümü (`Nothing selected` = hepsi) | `192.168.10.10` | `5514` | Kapalı (Standart BSD) | `SIEM-Firewall-Filterlog` |
| 2 | Açık | `UDP(4)` | `suricata` | Tümü | `192.168.10.10` | `5515` | Kapalı | `SIEM-Suricata-EVE` |

> **Ayar Gerekçesi:** `Suricata → Settings` altında `eve syslog output` etkinleştirildiğinde Suricata tüm tespitlerini yapılandırılmış JSON (`EVE`) olarak yerel syslog'a yazar; yukarıdaki 2. kural bu JSON kayıtlarını bozmadan `UDP 5515` üzerinden doğrudan `siem01` Logstash servisine iletir.
