## SIEM Sayısal Ölçüm Özeti

| Metrik | Ölçülen Değer |
|---|---|
| Toplam İşlenen Güvenlik Logu | 4735 |
| Ortalama Log Hızı (Aktif Saniyelerde EPS) | 9.34 olay/sn |
| Tepe Log Hızı (Maksimum EPS) | 750 olay/sn |
| Ortalama Uçtan Uca Gecikme | 507.4 ms |
| Medyan (P50) Gecikme | 463.3 ms |
| P95 Gecikme | 1041.8 ms |
| Maksimum Gecikme | 1490.0 ms |

### Kaynak Veri Kümesi Dağılımı

| Veri Kümesi (`event.dataset`) | Kayıt Sayısı |
|---|---|
| `opnsense.filterlog` | 4640 |
| `suricata.eve` | 35 |
| `system.auth` | 35 |
| `system.syslog` | 14 |
| `apache.access` | 11 |

### Tetiklenen En Sık Kurallar ve İmzalar

| Kural / İmza (`rule.name`) | Tetiklenme Sayısı |
|---|---|
| Firewall Allowed Traffic | 4162 |
| Firewall Blocked Traffic | 478 |
| SSH Failed Login Attempt | 8 |
| OPNsense test eicar virus | 2 |
| ET SCAN Sqlmap SQL Injection Scan | 1 |
| ET WEB_SERVER /bin/bash In URI, Possible Shell Command Execution Attempt Within Web Exploit | 1 |
| ET WEB_SERVER /etc/passwd Detected in URI | 1 |
| ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt | 1 |
| SSH Successful Login | 1 |
