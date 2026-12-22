#!/usr/bin/env python3
"""
web01 (172.16.20.10) — Konteynerize DMZ Hedef Sunucusu (HTTP:80 + SSH:22 Test + UDP 5516 Syslog)
Proje: Firewall + Suricata + ELK ile Merkezi Log Analizi — Oğuzhan Bıçakcı (234410084)
"""

import datetime
import http.server
import os
import socket
import socketserver
import threading

LOGSTASH_HOST = os.environ.get("LOGSTASH_HOST", "logstash")
LOGSTASH_PORT = int(os.environ.get("LOGSTASH_SYSLOG_PORT", "5516"))

# Standart 68-bayt zararsız EICAR test dizgesi (Etik Kural 2 uyumlu)
EICAR_68B = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def send_syslog_5516(tag: str, body: str) -> None:
    ts = datetime.datetime.now().strftime("%b %d %H:%M:%S")
    msg = f"<38>{ts} web01 {tag}: {body}".encode("utf-8")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(msg, (LOGSTASH_HOST, LOGSTASH_PORT))
    except Exception as exc:
        print(f"[syslog-5516 uyari] {exc}", flush=True)


class DmzHttpHandler(http.server.BaseHTTPRequestHandler):
    server_version = "Apache/2.4.62 (Ubuntu-DMZ-Sim)"

    def do_GET(self):
        client_ip = self.headers.get("X-Simulated-Client-IP", self.client_address[0])
        if self.path.startswith("/eicar.com.txt"):
            payload = EICAR_68B.encode("ascii")
            status = 200
            ctype = "text/plain; charset=us-ascii"
        else:
            html = (
                "<html><head><title>web01 DMZ Target (DVWA Lab)</title></head>"
                "<body><h1>web01 (172.16.20.10) - Isolated DMZ Web Service</h1>"
                "<p>Centralized Log Analysis Lab Target</p></body></html>"
            )
            payload = html.encode("utf-8")
            status = 200
            ctype = "text/html; charset=utf-8"

        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

        now_clf = datetime.datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0000")
        apache_line = f'{client_ip} - - [{now_clf}] "GET {self.path} HTTP/1.1" {status} {len(payload)}'
        send_syslog_5516("dvwa-apache", apache_line)

    def log_message(self, fmt, *args):
        print(f"[dmz-http] {self.client_address[0]} - {fmt % args}", flush=True)


def run_ssh_auth_simulator():
    """TCP 22 üzerinde kontrollü kimlik doğrulama reddi üretip sshd-session[PID] Syslog kaydı gönderir."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 22))
    srv.listen(16)
    print("[dmz-ssh] TCP 22 kimlik dogrulama test dinleyicisi aktif.", flush=True)
    while True:
        conn, addr = srv.accept()
        with conn:
            conn.settimeout(3.0)
            src_ip, src_port = addr[0], addr[1]
            try:
                conn.sendall(b"SSH-2.0-OpenSSH_10.2p1 Ubuntu-DMZ-Sim\r\n")
                data = conn.recv(256).decode("utf-8", errors="ignore").strip()
                user = "root"
                if data.startswith("USER:"):
                    parts = data.split("|")
                    user = parts[0].replace("USER:", "").strip() or "root"
                    if len(parts) > 1 and parts[1].startswith("SRC:"):
                        src_ip = parts[1].replace("SRC:", "").strip()
                conn.sendall(b"Permission denied (publickey,password).\r\n")
            except Exception:
                user = "admin"
            send_syslog_5516(
                "sshd-session[4120]",
                f"Failed password for invalid user {user} from {src_ip} port {src_port} ssh2",
            )


if __name__ == "__main__":
    t = threading.Thread(target=run_ssh_auth_simulator, daemon=True)
    t.start()
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("0.0.0.0", 80), DmzHttpHandler) as httpd:
        print("[dmz-web] HTTP:80 ve UDP:5516 Syslog ileticisi hazir.", flush=True)
        httpd.serve_forever()
