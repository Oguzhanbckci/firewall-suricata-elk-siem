# Kibana Panoları

| # | Pano | İçerik |
|---|---|---|
| P1 | Güvenlik Genel Bakış (SOC) | Toplam olay, alarm şiddet dağılımı, en çok saldıran IP'ler, zaman çizelgesi, tetiklenen uyarılar |
| P2 | Firewall Trafik Analizi | İzin verilen / engellenen trafik, en çok engellenen portlar, bölgeler arası akışlar |
| P3 | Suricata IDS/IPS Analizi | İmza adları, kategoriler, kaynak-hedef eşleşmeleri, şiddet seviyeleri |
| P4 | Log Hattı Performansı | Saniyedeki olay sayısı (EPS), kaynak bazında log hacmi, gecikme |

Panolar Kibana'dan `.ndjson` olarak dışa aktarılıp bu klasöre kaydedilecektir (Kibana > Stack Management > Saved Objects > Import ile tekrar yüklenebilir).
