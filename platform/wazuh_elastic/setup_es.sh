#!/usr/bin/env bash
# Chuẩn bị Elasticsearch cho đồ án UEBA (chạy được nhiều lần, không xoá dữ liệu):
#   1. replica = 0 cho index hiện có (1 node -> cluster yellow -> green)
#   2. template mặc định replica = 0 cho index tạo sau này
#   3. index template lanl-auth*, alerts-ueba* (templates/*.json)
#   4. tạo sẵn 2 index rỗng lanl-auth, alerts-ueba
#
#   ES_URL=https://192.168.157.134:9200 ES_PASS='...' bash setup_es.sh
set -euo pipefail
cd "$(dirname "$0")"
ES_URL=${ES_URL:-https://localhost:9200}
: "${ES_PASS:?Đặt ES_PASS=<mật khẩu elastic>}"
c() { curl -sk -u "elastic:$ES_PASS" -H 'Content-Type: application/json' "$@"; echo; }

echo "[1/4] replica=0 cho index hiện có (bỏ qua index hệ thống)"
c -X PUT "$ES_URL/*,-.*/_settings?expand_wildcards=open" -d '{"index":{"number_of_replicas":0}}'
# list/item của Kibana Security (data stream ẩn) cũng mặc định replica=1
c -X PUT "$ES_URL/.ds-.lists-*,.ds-.items-*/_settings?expand_wildcards=all" -d '{"index":{"number_of_replicas":0}}'

echo "[2/4] template mặc định replica=0 (priority thấp nhất)"
c -X PUT "$ES_URL/_index_template/default-single-node" -d '{
  "index_patterns": ["winlogbeat-*", "linux-logs-*", "suricata-*"],
  "priority": 1,
  "template": {"settings": {"number_of_replicas": 0}}
}'

echo "[3/4] index template UEBA"
for t in templates/*.json; do
  name=$(basename "$t" .json)
  c -X PUT "$ES_URL/_index_template/$name" --data-binary "@$t"
done

echo "[4/4] tạo index (đã có thì báo resource_already_exists – bình thường)"
for i in lanl-auth alerts-ueba; do c -X PUT "$ES_URL/$i"; done

c "$ES_URL/_cluster/health?filter_path=status,unassigned_shards"
