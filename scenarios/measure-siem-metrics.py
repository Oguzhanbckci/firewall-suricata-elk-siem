#!/usr/bin/env python3
"""
SIEM Sayısal Performans ve Doğrulama Ölçüm Betiği (Test ve Ölçüm Kriteri).

Elasticsearch üzerinde toplanan güvenlik loglarından:
- Veri kümesi bazında toplam olay sayısını,
- Saniyedeki maksimum ve ortalama olay hızını (EPS - Events Per Second),
- Uçtan uca log iletim gecikmesini (Ortalama, P50, P95, Maksimum ms),
- Firewall karar dağılımını ve Suricata alarm sayılarını
hesaplayarak Markdown tablosu halinde raporlar.
"""

import argparse
import base64
import json
import urllib.request


def es_post(es_url: str, auth: str, path: str, body: dict) -> dict:
    req = urllib.request.Request(
        f"{es_url.rstrip('/')}{path}",
        data=json.dumps(body).encode("utf-8"),
        headers={"Authorization": auth, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    parser = argparse.ArgumentParser(description="ELK SIEM Sayisal Olcum Araci")
    parser.add_argument("--es-url", default="http://127.0.0.1:9200")
    parser.add_argument("--user", default="elastic")
    parser.add_argument("--password", required=True)
    parser.add_argument("--window", default="now-1h", help="Olcum baslangic zamani (orn: now-15m, now-1h)")
    args = parser.parse_args()

    token = base64.b64encode(f"{args.user}:{args.password}".encode("utf-8")).decode("ascii")
    auth = f"Basic {token}"

    query_body = {
        "size": 0,
        "query": {"range": {"@timestamp": {"gte": args.window, "lte": "now"}}},
        "aggs": {
            "by_dataset": {"terms": {"field": "event.dataset", "size": 10}},
            "by_action": {"terms": {"field": "event.action", "size": 10}},
            "top_signatures": {"terms": {"field": "rule.name", "size": 10}},
            "lag_stats": {"stats": {"field": "metrics.ingest_lag_ms"}},
            "lag_percentiles": {"percentiles": {"field": "metrics.ingest_lag_ms", "percents": [50, 95, 99]}},
            "eps_buckets": {
                "date_histogram": {"field": "@timestamp", "fixed_interval": "1s", "min_doc_count": 1},
            },
            "max_eps": {"max_bucket": {"buckets_path": "eps_buckets>_count"}},
            "avg_eps": {"avg_bucket": {"buckets_path": "eps_buckets>_count"}},
        },
    }

    res = es_post(args.es_url, auth, "/logs-security-*/_search", query_body)
    total = res["hits"]["total"]["value"]
    aggs = res["aggregations"]
    lag = aggs["lag_stats"]
    pct = aggs["lag_percentiles"]["values"]
    max_eps = aggs.get("max_eps", {}).get("value") or 0.0
    avg_eps = aggs.get("avg_eps", {}).get("value") or 0.0

    print("## SIEM Sayısal Ölçüm Özeti\n")
    print("| Metrik | Ölçülen Değer |")
    print("|---|---|")
    print(f"| Toplam İşlenen Güvenlik Logu | {total} |")
    print(f"| Ortalama Log Hızı (Aktif Saniyelerde EPS) | {avg_eps:.2f} olay/sn |")
    print(f"| Tepe Log Hızı (Maksimum EPS) | {max_eps:.0f} olay/sn |")
    print(f"| Ortalama Uçtan Uca Gecikme | {(lag['avg'] or 0):.1f} ms |")
    print(f"| Medyan (P50) Gecikme | {(pct.get('50.0') or 0):.1f} ms |")
    print(f"| P95 Gecikme | {(pct.get('95.0') or 0):.1f} ms |")
    print(f"| Maksimum Gecikme | {(lag['max'] or 0):.1f} ms |\n")

    print("### Kaynak Veri Kümesi Dağılımı\n")
    print("| Veri Kümesi (`event.dataset`) | Kayıt Sayısı |")
    print("|---|---|")
    for b in aggs["by_dataset"]["buckets"]:
        print(f"| `{b['key']}` | {b['doc_count']} |")

    print("\n### Tetiklenen En Sık Kurallar ve İmzalar\n")
    print("| Kural / İmza (`rule.name`) | Tetiklenme Sayısı |")
    print("|---|---|")
    for b in aggs["top_signatures"]["buckets"]:
        print(f"| {b['key']} | {b['doc_count']} |")


if __name__ == "__main__":
    main()
