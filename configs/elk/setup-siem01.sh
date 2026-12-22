#!/usr/bin/env bash
# =============================================================================
# siem01 (192.168.10.10) - ELK Stack Otomatik Kurulum ve Guvenli Baslatma Betigi
# =============================================================================
set -euo pipefail

ELK_DIR="${1:-$HOME/elk}"
PASS="${SIEM_PASS:?Lutfen once 'export SIEM_PASS=<GUCLU_PAROLA>' ile ortam degiskeni belirleyin}"

echo "=== 1. Sistem paketleri ve Docker Engine kuruluyor ==="
sudo apt-get update -y
sudo apt-get install -y ca-certificates curl jq rsyslog tcpdump docker.io docker-compose-v2
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER" || true

echo "=== 2. Elasticsearch cekirdek sanal bellek ayari (vm.max_map_count) ==="
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-elasticsearch.conf >/dev/null
sudo sysctl --system >/dev/null

echo "=== 3. Yerel .env dosyasi olusturuluyor (Git disinda tutulur) ==="
cd "$ELK_DIR"
cat > .env <<EOF
ELASTIC_VERSION=8.17.2
ELASTIC_PASSWORD=${PASS}
KIBANA_SYSTEM_PASSWORD=${PASS}
ES_JAVA_OPTS=-Xms3g -Xmx3g
LS_JAVA_OPTS=-Xms1g -Xmx1g
TZ=Europe/Istanbul
EOF
chmod 600 .env

echo "=== 4. Once Elasticsearch baslatiliyor ve saglik kontrolu bekleniyor ==="
sudo docker compose up -d elasticsearch

echo -n "Elasticsearch hazir olmasi bekleniyor"
for i in $(seq 1 60); do
  if curl -s -u "elastic:${PASS}" http://127.0.0.1:9200/_cluster/health | grep -q '"status":"green"\|"status":"yellow"'; then
    echo " -> HAZIR!"
    break
  fi
  echo -n "."
  sleep 3
done

echo "=== 5. kibana_system kullanici parolasi ve ECS indeks sablonu tanimlaniyor ==="
curl -s -X POST -u "elastic:${PASS}" \
  -H "Content-Type: application/json" \
  "http://127.0.0.1:9200/_security/user/kibana_system/_password" \
  -d "{\"password\":\"${PASS}\"}" >/dev/null

curl -s -X PUT -u "elastic:${PASS}" \
  -H "Content-Type: application/json" \
  "http://127.0.0.1:9200/_index_template/logs_security_ecs_template" \
  -d @./elasticsearch/index-template.json
echo ""

echo "=== 6. Logstash ve Kibana servisleri baslatiliyor ==="
sudo docker compose up -d logstash kibana

echo -n "Kibana web arayuzu (http://192.168.10.10:5601) bekleniyor"
for i in $(seq 1 60); do
  if curl -s -I http://127.0.0.1:5601/api/status | grep -q "200 OK\|302 Found"; then
    echo " -> HAZIR!"
    break
  fi
  echo -n "."
  sleep 3
done

echo "=== KURULUM TAMAMLANDI ==="
sudo docker compose ps
