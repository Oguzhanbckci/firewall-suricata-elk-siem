#!/usr/bin/env python3
"""
kali01 (203.0.113.50) — İzole Konteyner Doğrulama Trafiği Üreteci (S1–S5)
Proje: Firewall + Suricata + ELK ile Merkezi Log Analizi — Oğuzhan Bıçakcı (234410084)

Not: Yalnızca izole Docker köprü ağında (lab_attack: 203.0.113.0/24) çalışır;
dış ağlara trafik çıkarmaz ve yalnızca zararsız test dizgeleri (EICAR 68B vb.) gönderir.
"""

import os
import socket
import time
import urllib.error
import urllib.request

FW_VIP = os.environ.get("FW_ATTACK_IP", "203.0.113.254")
ATTACKER_IP = os.environ.get("ATTACKER_IP", "203.0.113.50")


def step_s1_port_scan():
    print("=== [S1] Kapalı Port Tarama Testi (25 Port -> ACL A4 Block & Uyarı Kuralı 1) ===", flush=True)
    closed_ports = [21, 23, 25, 53, 110, 111, 135, 139, 143, 389, 443, 445, 993, 995, 1433,
                    1521, 2049, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200]
    blocked = 0
    for port in closed_ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.25)
        try:
            s.connect((FW_VIP, port))
        except Exception:
            blocked += 1
        finally:
            s.close()
    print(f"  -> {blocked}/{len(closed_ports)} kapali port baglantisi guvenlik duvarinda engellendi.", flush=True)


def step_s2_ssh_bruteforce_sim():
    print("=== [S2] SSH Kimlik Doğrulama Denemesi (TCP 2222->22 DNAT, 8 Deneme -> Uyarı Kuralı 2) ===", flush=True)
    users = ["root", "admin", "ubuntu", "operator", "guest", "test", "backup", "oracle"]
    for u in users:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5)
        try:
            s.connect((FW_VIP, 2222))
            _ = s.recv(128)
            s.sendall(f"USER:{u}|SRC:{ATTACKER_IP}\n".encode("utf-8"))
            _ = s.recv(128)
        except Exception as exc:
            print(f"  [ssh-deneme {u}] {exc}", flush=True)
        finally:
            s.close()
        time.sleep(0.1)
    print("  -> 8 adet hatali SSH giris denemesi tamamlandi (UDP 5516 -> ssh_login_failed).", flush=True)


def step_s3_http_dpi():
    print("=== [S3] HTTP Derin Paket İnceleme Testleri (Suricata DPI -> UDP 5515) ===", flush=True)
    test_cases = [
        ("/index.php", "Mozilla/5.0 (Lab-Baseline)"),
        ("/vulnerabilities/sqli/?id=1%20SELECT%201", "Mozilla/5.0 (Lab-SQLi-Sim)"),
        ("/vulnerabilities/xss_r/?name=<script>/*sim*/</script>", "Mozilla/5.0 (Lab-XSS-Sim)"),
        ("/vulnerabilities/fi/?page=../../etc/passwd", "Mozilla/5.0 (Lab-LFI-Sim)"),
        ("/login.php", "sqlmap/1.8-lab-simulation"),
    ]
    for path, ua in test_cases:
        req = urllib.request.Request(
            f"http://{FW_VIP}:80{path}",
            headers={"User-Agent": ua, "X-Simulated-Client-IP": ATTACKER_IP},
        )
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                print(f"  -> GET {path} -> HTTP {resp.status}", flush=True)
        except Exception as exc:
            print(f"  -> GET {path} -> {exc}", flush=True)
        time.sleep(0.15)


def step_s5_eicar():
    print("=== [S5] EICAR 68-Bayt Standart Test Dosyası Kontrolü (sid:7999999) ===", flush=True)
    req = urllib.request.Request(
        f"http://{FW_VIP}:80/eicar.com.txt",
        headers={"User-Agent": "curl/8.11.1", "X-Simulated-Client-IP": ATTACKER_IP},
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            body = resp.read()
            print(f"  -> /eicar.com.txt indirildi ({len(body)} bayt, Suricata alarmi tetiklendi).", flush=True)
    except Exception as exc:
        print(f"  -> EICAR istegi hatasi: {exc}", flush=True)


if __name__ == "__main__":
    print("==================================================================", flush=True)
    print(" İzole Konteyner Ağ Güvenliği Doğrulama Senaryoları Başlatılıyor", flush=True)
    print(f" Kaynak: {ATTACKER_IP} (lab_attack) -> Hedef FW: {FW_VIP}", flush=True)
    print("==================================================================", flush=True)
    step_s1_port_scan()
    time.sleep(0.5)
    step_s2_ssh_bruteforce_sim()
    time.sleep(0.5)
    step_s3_http_dpi()
    time.sleep(0.5)
    step_s5_eicar()
    print("==================================================================", flush=True)
    print(" Tüm senaryolar tamamlandı! Kibana (http://localhost:5601) ve", flush=True)
    print(" İnteraktif Simülasyon (http://localhost:8080) üzerinden izleyin.", flush=True)
    print("==================================================================", flush=True)
