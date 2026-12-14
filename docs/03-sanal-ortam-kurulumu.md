# 3. Sanal Ortam ve Ağ Kurulumu (Tekrarlanabilir Yapılandırma)

Değerlendirme kriterlerindeki **"Tekrarlanabilir komutlar, her ayarın nedeni ve güvenli varsayılanlar"** ilkesine uygun olarak tüm VirtualBox sanal ağları ve 4 sanal makine elle tıklamak yerine [`configs/virtualbox/01-lab-kurulum.ps1`](../configs/virtualbox/01-lab-kurulum.ps1) betiği ile otomatik oluşturulmaktadır.

---

## 3.1 Ayarların Teknik ve Güvenlik Gerekçeleri

| Ayar / Parametre | Uygulanan Değer | Neden Bu Şekilde Seçildi? |
|---|---|---|
| Host-Only IP (`lab-lan`) | `192.168.10.2/24` | Windows ana makinenin OPNsense (`192.168.10.1`) ve Kibana (`192.168.10.10:5601`) yönetim arayüzlerine dış ağdan izole şekilde erişebilmesi için. |
| VirtualBox yerleşik DHCP | **Kapatıldı (`remove`)** | LAN ağında kontrolsüz ikinci bir DHCP sunucusunun OPNsense ağ geçidiyle çakışmasını önlemek için (güvenli varsayılan). |
| Ağ kartı modeli (`--nictype`) | `82540EM` (Intel PRO/1000) | FreeBSD (`em0–em3`) üzerinde Suricata IDS/IPS paket yakalama (`netmap`/libpcap) ile en kararlı çalışan sürücüdür. |
| Saat senkronizasyonu (`--rtcuseutc`) | `on` (UTC) | Merkezi log analizinde farklı makinelerden gelen Syslog zaman damgalarının (`@timestamp`) birbiriyle kaymaması için tüm VM donanım saatleri UTC tutulur. |
| `fw01` ağ kartı sırası | NIC1: `NAT` (`em0` - WAN)<br/>NIC2: `Host-Only` (`em1` - LAN)<br/>NIC3: `intnet: lab-dmz` (`em2` - DMZ)<br/>NIC4: `intnet: lab-attack` (`em3` - OPT1) | Bölgeler arası fiziksel/mantıksal ayrım: `lab-dmz` ve `lab-attack` tamamen VirtualBox iç anahtarında (`intnet`) çalışır, Windows'a veya gerçek internete doğrudan bağlı değildir. |
| `kali01` ağ kısıtlaması | Yalnızca NIC1: `intnet: lab-attack`<br/>NIC2/3/4: `none` | **Etik Kural 1 güvencesi:** Saldırgan makinenin NAT veya Bridged bağlantısı yoktur. Ürettiği hiçbir tarama veya flood paketi okul/ev ağına veya internete fiziksel olarak çıkamaz; yalnızca `fw01` üzerindeki `em3` (`203.0.113.1`) bacağına çarpabilir. |
| Donanım kaynak dağılımı | `fw01`: 2 vCPU / 4 GB RAM<br/>`siem01`: 4 vCPU / 8 GB RAM<br/>`web01`: 1 vCPU / 2 GB RAM<br/>`kali01`: 2 vCPU / 4 GB RAM | Ders yönergesindeki *"IDS/IPS projelerinde Firewall için 4 GB RAM"* koşulunu sağlar; ELK için 8 GB RAM ayırırken 32 GB RAM'li ana makineye 14 GB güvenli pay bırakır. |

---

## 3.2 Betiği Çalıştırma Komutu

PowerShell üzerinden:

```powershell
powershell -ExecutionPolicy Bypass -File "$HOME\Desktop\firewall-suricata-elk-siem\configs\virtualbox\01-lab-kurulum.ps1"
```

Doğrulama komutları:

```powershell
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" list vms
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" list hostonlyifs
```
