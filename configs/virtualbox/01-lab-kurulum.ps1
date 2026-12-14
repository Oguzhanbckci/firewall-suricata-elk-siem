# =============================================================================
# Firewall + Suricata + ELK Merkezi Log Analizi Laboratuvarı
# VirtualBox Sanal Ağ ve Sanal Makine Otomatik Kurulum Betiği
# =============================================================================
# Bu betik tekrarlanabilir kurulum için VBoxManage aracını kullanarak:
# 1. Host-Only yönetim ağını (192.168.10.0/24, Windows Host: 192.168.10.2) ayarlar
# 2. fw01 (OPNsense 26.7 - 4 ağ kartlı: WAN, LAN, DMZ, ATTACK) oluşturur
# 3. siem01 (Ubuntu Server 26.04.1 - LAN) oluşturur
# 4. web01 (Ubuntu Server 26.04.1 - DMZ) oluşturur
# 5. kali01 (Kali Linux 2026.3 - yalnızca izole lab-attack ağında) kaydeder
# =============================================================================

$ErrorActionPreference = "Stop"

$VBox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
if (-not (Test-Path $VBox)) {
    throw "VirtualBox bulunamadi: $VBox"
}

$LabDir       = "$HOME\LabVM"
$OpnsenseIso  = "$LabDir\OPNsense-26.7-dvd-amd64.iso"
$UbuntuIso    = "$HOME\Downloads\ubuntu-26.04.1-live-server-amd64.iso"
$KaliVboxFile = "$LabDir\kali-linux-2026.3-virtualbox-amd64\kali-linux-2026.3-virtualbox-amd64.vbox"

foreach ($f in @($OpnsenseIso, $UbuntuIso, $KaliVboxFile)) {
    if (-not (Test-Path $f)) {
        throw "Gerekli imaj dosyasi bulunamadi: $f"
    }
}

Write-Host "=== 1. Host-Only LAN Agi Kontrol Ediliyor ==="
$hoRaw = & $VBox list hostonlyifs
$adapterLine = $hoRaw | Where-Object { $_ -match '^Name:\s+(.+)$' } | Select-Object -First 1
if (-not $adapterLine) {
    throw "Host-Only adaptoru bulunamadi. VirtualBox -> Dosya/Araclar -> Ag Yoneticisi (Ctrl+H) icinden olusturun."
}
$HostOnlyAdapter = ($adapterLine -replace '^Name:\s+', '').Trim()
$currentIpLine = $hoRaw | Where-Object { $_ -match '^IPAddress:\s+(.+)$' } | Select-Object -First 1
$currentIp = if ($currentIpLine) { ($currentIpLine -replace '^IPAddress:\s+', '').Trim() } else { "Bilinmiyor" }
Write-Host "Kullanilan Host-Only Adaptor: $HostOnlyAdapter (Mevcut IP: $currentIp)"

# Windows ag karti IP degisikligi (hostonlyif ipconfig) yonetici yetkisi (UAC) gerektirir.
# Arka planda gizli UAC penceresine takilmamak icin yalnizca Yonetici PowerShell icindeyse otomatik degistiriyoruz.
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($currentIp -ne "192.168.10.2") {
    if ($isAdmin) {
        Write-Host "Yonetici yetkisi algilandi, Host-Only IP 192.168.10.2 olarak ayarlaniyor..."
        & $VBox hostonlyif ipconfig "$HostOnlyAdapter" --ip 192.168.10.2 --netmask 255.255.255.0
    } else {
        Write-Host "[BILGI] Host-Only IP su an $currentIp. 192.168.10.2 yapmak icin VirtualBox (Ctrl+H) veya Yonetici PowerShell kullanilacak."
    }
}

# Cakismayi onlemek icin VirtualBox'in kendi Host-Only DHCP sunucusunu devre disi birakiyoruz
$dhcpNetName = "HostInterfaceNetworking-$HostOnlyAdapter"
$dhcpRaw = (& $VBox list dhcpservers) -join "`n"
if ($dhcpRaw -match [regex]::Escape($dhcpNetName)) {
    Write-Host "Host-Only uzerindeki yerlesik VirtualBox DHCP sunucusu devre disi birakiliyor..."
    & $VBox dhcpserver modify --network="$dhcpNetName" --disable
}

$existingVms = (& $VBox list vms) -join "`n"

# -----------------------------------------------------------------------------
# 2. fw01 - OPNsense Firewall + Suricata (2 vCPU, 4 GB RAM, 20 GB Disk, 4 NIC)
# -----------------------------------------------------------------------------
Write-Host "=== 2. fw01 (OPNsense + Suricata) Kontrol Ediliyor ==="
if ($existingVms -notmatch '"fw01"') {
    & $VBox createvm --name "fw01" --ostype "FreeBSD_64" --basefolder "$LabDir" --register
    & $VBox modifyvm "fw01" `
        --cpus 2 `
        --memory 4096 `
        --vram 16 `
        --graphicscontroller vmsvga `
        --ioapic on `
        --rtcuseutc on `
        --audio-enabled off `
        --boot1 dvd --boot2 disk --boot3 none --boot4 none `
        --nic1 nat --nictype1 82540EM --cableconnected1 on `
        --nic2 hostonly --hostonlyadapter2 "$HostOnlyAdapter" --nictype2 82540EM --cableconnected2 on `
        --nic3 intnet --intnet3 "lab-dmz" --nictype3 82540EM --cableconnected3 on `
        --nic4 intnet --intnet4 "lab-attack" --nictype4 82540EM --cableconnected4 on

    $fwDisk = "$LabDir\fw01\fw01.vdi"
    & $VBox createmedium disk --filename "$fwDisk" --size 20480 --format VDI
    & $VBox storagectl "fw01" --name "SATA" --add sata --controller IntelAhci --portcount 2 --hostiocache on
    & $VBox storageattach "fw01" --storagectl "SATA" --port 0 --device 0 --type hdd --medium "$fwDisk"
    & $VBox storageattach "fw01" --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium "$OpnsenseIso"
    Write-Host "fw01 basariyla olusturuldu."
} else {
    Write-Host "fw01 zaten mevcut, atlandi."
}

# -----------------------------------------------------------------------------
# 3. siem01 - Ubuntu Server ELK (4 vCPU, 8 GB RAM, 60 GB Disk, LAN)
# -----------------------------------------------------------------------------
Write-Host "=== 3. siem01 (Ubuntu Server - ELK) Kontrol Ediliyor ==="
if ($existingVms -notmatch '"siem01"') {
    & $VBox createvm --name "siem01" --ostype "Ubuntu_64" --basefolder "$LabDir" --register
    & $VBox modifyvm "siem01" `
        --cpus 4 `
        --memory 8192 `
        --vram 16 `
        --graphicscontroller vmsvga `
        --ioapic on `
        --rtcuseutc on `
        --audio-enabled off `
        --boot1 dvd --boot2 disk --boot3 none --boot4 none `
        --nic1 hostonly --hostonlyadapter1 "$HostOnlyAdapter" --nictype1 82540EM --cableconnected1 on `
        --nic2 none --nic3 none --nic4 none

    $siemDisk = "$LabDir\siem01\siem01.vdi"
    & $VBox createmedium disk --filename "$siemDisk" --size 61440 --format VDI
    & $VBox storagectl "siem01" --name "SATA" --add sata --controller IntelAhci --portcount 2 --hostiocache on
    & $VBox storageattach "siem01" --storagectl "SATA" --port 0 --device 0 --type hdd --medium "$siemDisk"
    & $VBox storageattach "siem01" --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium "$UbuntuIso"
    Write-Host "siem01 basariyla olusturuldu."
} else {
    Write-Host "siem01 zaten mevcut, atlandi."
}

# -----------------------------------------------------------------------------
# 4. web01 - Ubuntu Server Hedef DMZ (1 vCPU, 2 GB RAM, 20 GB Disk, lab-dmz)
# -----------------------------------------------------------------------------
Write-Host "=== 4. web01 (Ubuntu Server - DMZ Hedef) Kontrol Ediliyor ==="
if ($existingVms -notmatch '"web01"') {
    & $VBox createvm --name "web01" --ostype "Ubuntu_64" --basefolder "$LabDir" --register
    & $VBox modifyvm "web01" `
        --cpus 1 `
        --memory 2048 `
        --vram 16 `
        --graphicscontroller vmsvga `
        --ioapic on `
        --rtcuseutc on `
        --audio-enabled off `
        --boot1 dvd --boot2 disk --boot3 none --boot4 none `
        --nic1 intnet --intnet1 "lab-dmz" --nictype1 82540EM --cableconnected1 on `
        --nic2 none --nic3 none --nic4 none

    $webDisk = "$LabDir\web01\web01.vdi"
    & $VBox createmedium disk --filename "$webDisk" --size 20480 --format VDI
    & $VBox storagectl "web01" --name "SATA" --add sata --controller IntelAhci --portcount 2 --hostiocache on
    & $VBox storageattach "web01" --storagectl "SATA" --port 0 --device 0 --type hdd --medium "$webDisk"
    & $VBox storageattach "web01" --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium "$UbuntuIso"
    Write-Host "web01 basariyla olusturuldu."
} else {
    Write-Host "web01 zaten mevcut, atlandi."
}

# -----------------------------------------------------------------------------
# 5. kali01 - Kali Linux Saldirgan (2 vCPU, 4 GB RAM, YALNIZCA izole lab-attack)
# -----------------------------------------------------------------------------
Write-Host "=== 5. kali01 (Kali Linux - Izole Saldirgan) Kontrol Ediliyor ==="
[xml]$kaliXml = Get-Content $KaliVboxFile
$kaliUuid = $kaliXml.VirtualBox.Machine.uuid
if ($existingVms -notmatch [regex]::Escape($kaliUuid) -and $existingVms -notmatch '"kali01"') {
    & $VBox registervm "$KaliVboxFile"
}
# Isim ve ag izolasyonunu zorunlu olarak kali01 / lab-attack yapiyoruz (Etik Kural 1)
& $VBox modifyvm "$kaliUuid" `
    --name "kali01" `
    --cpus 2 `
    --memory 4096 `
    --audio-enabled off `
    --nic1 intnet --intnet1 "lab-attack" --nictype1 82540EM --cableconnected1 on `
    --nic2 none --nic3 none --nic4 none
Write-Host "kali01 izole lab-attack agina baglandi."

Write-Host "=== KURULUM TAMAMLANDI: Kayitli Sanal Makineler ==="
& $VBox list vms
