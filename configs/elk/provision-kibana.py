#!/usr/bin/env python3
"""
Kibana 8.x Otomatik Veri Görünümü (Data View), 4 Pano (Dashboard) ve
3 Eşik Tabanlı Uyarı Kuralı (Threshold Alert Rules) Kurulum Betiği.

Kullanım (siem01 veya Windows yönetici makinesinden):
  python3 provision-kibana.py --kibana-url http://192.168.10.10:5601 --password "<ELASTIC_PASSWORD>"
"""

import argparse
import base64
import json
import sys
import urllib.error
import urllib.request

DATA_VIEW_ID = "logs-security-dataview"


def api_request(base_url: str, auth_header: str, method: str, path: str, payload=None):
    url = f"{base_url.rstrip('/')}{path}"
    headers = {
        "Authorization": auth_header,
        "kbn-xsrf": "true",
        "Content-Type": "application/json",
    }
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        print(f"[HATA] {method} {path} -> HTTP {e.code}: {err_body}", file=sys.stderr)
        raise


def make_vis(vis_id: str, title: str, vis_type: str, aggs: list, query: str = "", extra_params: dict = None):
    params = {"addTooltip": True, "addLegend": True}
    if vis_type == "metric":
        params = {
            "addTooltip": True,
            "addLegend": False,
            "type": "metric",
            "metric": {
                "percentageMode": False,
                "useRanges": False,
                "colorSchema": "Green to Red",
                "metricColorMode": "None",
                "colorsRange": [{"from": 0, "to": 10000}],
                "labels": {"show": True},
                "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": 42},
            },
        }
    elif vis_type == "pie":
        params = {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True}
    elif vis_type in ("histogram", "horizontal_bar", "line"):
        params = {"type": "histogram" if vis_type != "line" else "line", "addTooltip": True, "addLegend": True, "legendPosition": "right"}
    elif vis_type == "table":
        params = {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False, "showTotal": True, "totalFunc": "sum"}

    if extra_params:
        params.update(extra_params)

    return {
        "id": vis_id,
        "attributes": {
            "title": title,
            "visState": json.dumps({"title": title, "type": vis_type, "aggs": aggs, "params": params}),
            "uiStateJSON": "{}",
            "description": "",
            "version": 1,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "query": {"query": query, "language": "kuery"},
                    "filter": [],
                    "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
                })
            },
        },
        "references": [
            {
                "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                "type": "index-pattern",
                "id": DATA_VIEW_ID,
            }
        ],
    }


def make_dashboard(dash_id: str, title: str, description: str, panel_vis_ids: list):
    panels = []
    refs = []
    cols = 24
    for idx, (vis_id, x, y, w, h) in enumerate(panel_vis_ids, start=1):
        panel_idx = str(idx)
        panels.append({
            "version": "8.17.2",
            "type": "visualization",
            "gridData": {"x": x, "y": y, "w": w, "h": h, "i": panel_idx},
            "panelIndex": panel_idx,
            "embeddableConfig": {"enhancements": {}},
            "panelRefName": f"panel_{panel_idx}",
        })
        refs.append({"name": f"panel_{panel_idx}", "type": "visualization", "id": vis_id})

    return {
        "id": dash_id,
        "attributes": {
            "title": title,
            "description": description,
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "hidePanelTitles": False}),
            "version": 1,
            "timeRestore": True,
            "timeTo": "now",
            "timeFrom": "now-1h",
            "refreshInterval": {"pause": False, "value": 5000},
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})
            },
        },
        "references": refs,
    }


def build_all_visualizations():
    count_metric = {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Olay Sayısı"}}
    time_segment = {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment", "params": {"field": "@timestamp", "interval": "auto", "min_doc_count": 0}}

    return [
        # --- PANO 1: SOC Genel Bakış ---
        make_vis("vis-soc-total", "Toplam Güvenlik Olayı", "metric", [count_metric]),
        make_vis("vis-soc-alerts", "Suricata IDS Alarmları", "metric", [count_metric], query='event.kind : "alert"'),
        make_vis("vis-soc-blocks", "Firewall Engellenen Paketler", "metric", [count_metric], query='event.action : "block"'),
        make_vis("vis-soc-ssh-fail", "Başarısız SSH Girişleri", "metric", [count_metric], query='event.action : "ssh_login_failed"'),
        make_vis("vis-soc-timeline", "Zamana Göre Kaynak Bazlı Güvenlik Olayları", "histogram", [
            count_metric,
            time_segment,
            {"id": "3", "enabled": True, "type": "terms", "schema": "group", "params": {"field": "event.dataset", "size": 5, "order": "desc", "orderBy": "1"}},
        ]),
        make_vis("vis-soc-top-src", "En Çok Saldıran / Trafik Üreten Kaynak IP'ler", "table", [
            count_metric,
            {"id": "2", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "source.ip", "size": 10, "order": "desc", "orderBy": "1", "customLabel": "Kaynak IP"}},
            {"id": "3", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "network.zone", "size": 5, "order": "desc", "orderBy": "1", "customLabel": "Bölge"}},
        ]),
        make_vis("vis-soc-top-rules", "Tetiklenen En Kritik Kurallar ve İmzalar", "table", [
            count_metric,
            {"id": "2", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "rule.name", "size": 10, "order": "desc", "orderBy": "1", "customLabel": "Kural / İmza Adı"}},
            {"id": "3", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "observer.type", "size": 5, "order": "desc", "orderBy": "1", "customLabel": "Katman"}},
        ]),

        # --- PANO 2: Firewall Trafik Analizi ---
        make_vis("vis-fw-action-pie", "Firewall Karar Dağılımı (Pass / Block)", "pie", [
            count_metric,
            {"id": "2", "enabled": True, "type": "terms", "schema": "segment", "params": {"field": "event.action", "size": 5, "order": "desc", "orderBy": "1"}},
        ], query='event.dataset : "opnsense.filterlog"'),
        make_vis("vis-fw-zones", "Bölgelere Göre Firewall Trafiği (WAN / LAN / DMZ / ATTACK)", "pie", [
            count_metric,
            {"id": "2", "enabled": True, "type": "terms", "schema": "segment", "params": {"field": "network.zone", "size": 6, "order": "desc", "orderBy": "1"}},
        ], query='event.dataset : "opnsense.filterlog"'),
        make_vis("vis-fw-blocked-ports", "En Çok Engellenen Hedef Portlar (Port Tarama Görünürlüğü)", "horizontal_bar", [
            count_metric,
            {"id": "2", "enabled": True, "type": "terms", "schema": "segment", "params": {"field": "destination.port", "size": 15, "order": "desc", "orderBy": "1", "customLabel": "Hedef Port"}},
        ], query='event.dataset : "opnsense.filterlog" and event.action : "block"'),
        make_vis("vis-fw-timeline", "Zamana Göre Firewall İzin ve Engelleme Akışı", "histogram", [
            count_metric,
            time_segment,
            {"id": "3", "enabled": True, "type": "terms", "schema": "group", "params": {"field": "event.action", "size": 4, "order": "desc", "orderBy": "1"}},
        ], query='event.dataset : "opnsense.filterlog"'),

        # --- PANO 3: Suricata IDS/IPS Analizi ---
        make_vis("vis-sur-severity", "Suricata Alarm Önem Derecesi (Severity 1-3)", "pie", [
            count_metric,
            {"id": "2", "enabled": True, "type": "terms", "schema": "segment", "params": {"field": "event.severity", "size": 5, "order": "desc", "orderBy": "1"}},
        ], query='event.dataset : "suricata.eve" and event.kind : "alert"'),
        make_vis("vis-sur-categories", "Suricata Saldırı Kategorileri", "horizontal_bar", [
            count_metric,
            {"id": "2", "enabled": True, "type": "terms", "schema": "segment", "params": {"field": "rule.category", "size": 10, "order": "desc", "orderBy": "1"}},
        ], query='event.dataset : "suricata.eve" and event.kind : "alert"'),
        make_vis("vis-sur-signatures", "Yakalanan Suricata İmzaları ve Hedef Eşleşmeleri", "table", [
            count_metric,
            {"id": "2", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "rule.id", "size": 15, "order": "desc", "orderBy": "1", "customLabel": "SID"}},
            {"id": "3", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "rule.name", "size": 15, "order": "desc", "orderBy": "1", "customLabel": "İmza"}},
            {"id": "4", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "source.ip", "size": 5, "order": "desc", "orderBy": "1", "customLabel": "Saldırgan IP"}},
            {"id": "5", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "destination.port", "size": 5, "order": "desc", "orderBy": "1", "customLabel": "Hedef Port"}},
        ], query='event.dataset : "suricata.eve" and event.kind : "alert"'),
        make_vis("vis-sur-http-urls", "Şüpheli HTTP İstekleri ve Saldırı Yükleri (SQLi / XSS / EICAR)", "table", [
            count_metric,
            {"id": "2", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "http.request.method", "size": 5, "order": "desc", "orderBy": "1", "customLabel": "Metot"}},
            {"id": "3", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "url.original", "size": 15, "order": "desc", "orderBy": "1", "customLabel": "URL / Payload"}},
        ], query='url.original : *'),

        # --- PANO 4: Log Hattı Performansı ve Sayısal Ölçümler ---
        make_vis("vis-perf-avg-lag", "Ortalama Log Ulaşma Gecikmesi (ms)", "metric", [
            {"id": "1", "enabled": True, "type": "avg", "schema": "metric", "params": {"field": "metrics.ingest_lag_ms", "customLabel": "Ort. Gecikme (ms)"}},
            {"id": "2", "enabled": True, "type": "max", "schema": "metric", "params": {"field": "metrics.ingest_lag_ms", "customLabel": "Maks. Gecikme (ms)"}},
        ]),
        make_vis("vis-perf-eps", "Zaman Dilimine Göre İşlenen Log Hacmi (EPS Eğrisi)", "line", [
            count_metric,
            {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment", "params": {"field": "@timestamp", "interval": "second", "min_doc_count": 0}},
        ]),
        make_vis("vis-perf-lag-line", "Zamana Göre Ortalama Ayrıştırma ve İletim Gecikmesi (ms)", "line", [
            {"id": "1", "enabled": True, "type": "avg", "schema": "metric", "params": {"field": "metrics.ingest_lag_ms", "customLabel": "Gecikme (ms)"}},
            time_segment,
        ]),
    ]


def build_all_dashboards():
    return [
        make_dashboard(
            "dash-01-soc-overview",
            "P1 - SOC Tek Panel Saldırı Görünürlüğü (Genel Bakış)",
            "Firewall, Suricata IDS ve DMZ sunucu loglarının tek panelde birleştirilmiş güvenlik özeti",
            [
                ("vis-soc-total", 0, 0, 12, 8),
                ("vis-soc-alerts", 12, 0, 12, 8),
                ("vis-soc-blocks", 24, 0, 12, 8),
                ("vis-soc-ssh-fail", 36, 0, 12, 8),
                ("vis-soc-timeline", 0, 8, 48, 12),
                ("vis-soc-top-src", 0, 20, 24, 14),
                ("vis-soc-top-rules", 24, 20, 24, 14),
            ],
        ),
        make_dashboard(
            "dash-02-firewall-traffic",
            "P2 - OPNsense Firewall Trafik ve Engelleme Analizi",
            "Bölgeler arası trafik akışı, izin/engelleme oranları ve port tarama hedef dağılımı",
            [
                ("vis-fw-action-pie", 0, 0, 24, 12),
                ("vis-fw-zones", 24, 0, 24, 12),
                ("vis-fw-blocked-ports", 0, 12, 24, 14),
                ("vis-fw-timeline", 24, 12, 24, 14),
            ],
        ),
        make_dashboard(
            "dash-03-suricata-ids",
            "P3 - Suricata IDS/IPS Tehdit ve İmza Analizi",
            "Suricata tarafından yakalanan saldırı imzaları, önem seviyeleri ve HTTP saldırı yükleri",
            [
                ("vis-sur-severity", 0, 0, 20, 12),
                ("vis-sur-categories", 20, 0, 28, 12),
                ("vis-sur-signatures", 0, 12, 48, 14),
                ("vis-sur-http-urls", 0, 26, 48, 12),
            ],
        ),
        make_dashboard(
            "dash-04-pipeline-performance",
            "P4 - Log Hattı Performansı (EPS ve Uçtan Uca Gecikme Ölçümü)",
            "Yük testleri sırasında saniyedeki olay sayısı (EPS) ve milisaniye cinsinden log iletim gecikmesi",
            [
                ("vis-perf-avg-lag", 0, 0, 16, 10),
                ("vis-perf-lag-line", 16, 0, 32, 10),
                ("vis-perf-eps", 0, 10, 48, 14),
            ],
        ),
    ]


def build_threshold_rules():
    return [
        {
            "name": "Uyari Kurali 1 - Yuksek Yogunluklu Port Tarama Tespiti (>=20 Engellenen Paket / 1 dk)",
            "tags": ["lab-siem", "port-scan", "firewall"],
            "rule_type_id": ".es-query",
            "consumer": "alerts",
            "schedule": {"interval": "30s"},
            "params": {
                "index": ["logs-security-*"],
                "timeField": "@timestamp",
                "esQuery": json.dumps({
                    "query": {
                        "bool": {
                            "filter": [
                                {"term": {"event.dataset": "opnsense.filterlog"}},
                                {"term": {"event.action": "block"}},
                            ]
                        }
                    }
                }),
                "size": 100,
                "threshold": [20],
                "thresholdComparator": ">=",
                "timeWindowSize": 1,
                "timeWindowUnit": "m",
            },
            "actions": [],
        },
        {
            "name": "Uyari Kurali 2 - SSH Kaba Kuvvet (Brute-Force) Saldirisi (>=5 Basarisiz Giris / 1 dk)",
            "tags": ["lab-siem", "brute-force", "ssh"],
            "rule_type_id": ".es-query",
            "consumer": "alerts",
            "schedule": {"interval": "30s"},
            "params": {
                "index": ["logs-security-*"],
                "timeField": "@timestamp",
                "esQuery": json.dumps({
                    "query": {
                        "bool": {
                            "filter": [
                                {"term": {"event.action": "ssh_login_failed"}},
                            ]
                        }
                    }
                }),
                "size": 50,
                "threshold": [5],
                "thresholdComparator": ">=",
                "timeWindowSize": 1,
                "timeWindowUnit": "m",
            },
            "actions": [],
        },
        {
            "name": "Uyari Kurali 3 - SYN Flood / Yuksek Hacimli Saldiri Trafigi (>=200 Olay / 1 dk)",
            "tags": ["lab-siem", "dos-flood", "suricata"],
            "rule_type_id": ".es-query",
            "consumer": "alerts",
            "schedule": {"interval": "30s"},
            "params": {
                "index": ["logs-security-*"],
                "timeField": "@timestamp",
                "esQuery": json.dumps({
                    "query": {
                        "bool": {
                            "filter": [
                                {"term": {"network.zone": "ATTACK"}},
                            ]
                        }
                    }
                }),
                "size": 200,
                "threshold": [200],
                "thresholdComparator": ">=",
                "timeWindowSize": 1,
                "timeWindowUnit": "m",
            },
            "actions": [],
        },
    ]


def main():
    parser = argparse.ArgumentParser(description="Kibana 4 Pano ve 3 Esik Uyari Kurali Kurucu")
    parser.add_argument("--kibana-url", default="http://192.168.10.10:5601")
    parser.add_argument("--user", default="elastic")
    parser.add_argument("--password", required=True)
    parser.add_argument("--export-ndjson", default="", help="Olusturulan panolari .ndjson dosyasina disa aktar")
    args = parser.parse_args()

    token = base64.b64encode(f"{args.user}:{args.password}".encode("utf-8")).decode("ascii")
    auth_header = f"Basic {token}"

    print("1) Data View (logs-security-*) olusturuluyor...")
    try:
        api_request(args.kibana_url, auth_header, "POST", "/api/data_views/data_view", {
            "data_view": {
                "id": DATA_VIEW_ID,
                "title": "logs-security-*",
                "name": "Merkezi Guvenlik Loglari (ECS)",
                "timeFieldName": "@timestamp",
            },
            "override": True,
        })
    except urllib.error.HTTPError as e:
        if e.code != 409:
            raise

    print("2) 18 Gorsellestirme (Visualization) yukleniyor...")
    visualizations = build_all_visualizations()
    for v in visualizations:
        api_request(
            args.kibana_url,
            auth_header,
            "POST",
            f"/api/saved_objects/visualization/{v['id']}?overwrite=true",
            {"attributes": v["attributes"], "references": v["references"]},
        )

    print("3) 4 Kibana Panosu (Dashboard) yukleniyor...")
    dashboards = build_all_dashboards()
    for d in dashboards:
        api_request(
            args.kibana_url,
            auth_header,
            "POST",
            f"/api/saved_objects/dashboard/{d['id']}?overwrite=true",
            {"attributes": d["attributes"], "references": d["references"]},
        )

    print("4) 3 Esik Tabanli Uyari Kurali (Threshold Alert Rules) tanimlaniyor...")
    _, existing_rules = api_request(args.kibana_url, auth_header, "GET", "/api/alerting/rules/_find?per_page=100")
    existing_names = {r.get("name") for r in existing_rules.get("data", [])}
    for rule in build_threshold_rules():
        if rule["name"] not in existing_names:
            api_request(args.kibana_url, auth_header, "POST", "/api/alerting/rule", rule)
            print(f"   + Eklendi: {rule['name']}")
        else:
            print(f"   = Zaten mevcut: {rule['name']}")

    if args.export_ndjson:
        print(f"5) Panolar {args.export_ndjson} dosyasina disa aktariliyor...")
        url = f"{args.kibana_url.rstrip('/')}/api/saved_objects/_export"
        req = urllib.request.Request(
            url,
            data=json.dumps({
                "objects": [{"type": "dashboard", "id": d["id"]} for d in dashboards],
                "includeReferencesDeep": True,
            }).encode("utf-8"),
            headers={"Authorization": auth_header, "kbn-xsrf": "true", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            with open(args.export_ndjson, "wb") as f:
                f.write(resp.read())

    print("TAMAMLANDI: 4 Pano ve 3 Esik Tabanli Uyari Kurali Kibana'da aktif!")


if __name__ == "__main__":
    main()
