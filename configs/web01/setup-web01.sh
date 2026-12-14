#!/usr/bin/env bash
# =============================================================================
# web01 (172.16.20.10) - DMZ Hedef Sunucu (DVWA, SSH, EICAR, iperf3, rsyslog)
# =============================================================================
set -euo pipefail

WEB_DIR="${1:-$HOME/web01}"

echo "=== 1. Gerekli paketler (Docker, OpenSSH, rsyslog, iperf3, tcpdump) kuruluyor ==="
sudo apt-get update -y
sudo apt-get install -y ca-certificates curl openssh-server rsyslog iperf3 tcpdump docker.io docker-compose-v2
sudo systemctl enable --now ssh docker rsyslog

echo "=== 2. SSH Brute-Force senaryosu icin parola dogrulamasi aciliyor (izole DMZ) ==="
sudo sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
echo "PasswordAuthentication yes" | sudo tee /etc/ssh/sshd_config.d/99-lab-dmz.conf >/dev/null
sudo systemctl restart ssh

echo "=== 3. SSH auth.log kayitlari merkezi SIEM'e (192.168.10.10:5516) yonlendiriliyor ==="
sudo cp "$WEB_DIR/50-siem-rsyslog.conf" /etc/rsyslog.d/50-siem.conf
sudo systemctl restart rsyslog

echo "=== 4. DVWA web uygulamasi baslatiliyor ve EICAR test dosyasi ekleniyor ==="
cd "$WEB_DIR"
sudo docker compose up -d
sleep 4

# Etik Kural 2: Standart zararsiz EICAR test dizgesi (Suricata imza dogrulamasi icin)
EICAR_STR='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
sudo docker exec dmz-dvwa bash -c "printf '%s' '$EICAR_STR' > /var/www/html/eicar.com.txt"

echo "=== 5. Performans olcumu (Senaryo 4) icin arka planda iperf3 sunucusu aciliyor ==="
cat <<'EOF' | sudo tee /etc/systemd/system/iperf3-lab.service >/dev/null
[Unit]
Description=iperf3 Network Performance Measurement Server
After=network.target

[Service]
ExecStart=/usr/bin/iperf3 -s
Restart=always
User=nobody

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now iperf3-lab.service

echo "=== DMZ HEDEF SUNUCU (web01) HAZIR ==="
sudo docker compose ps
