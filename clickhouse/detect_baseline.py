import time
import logging
import clickhouse_connect
import os
from datetime import datetime

# ===================== CONFIG =====================
CHECK_INTERVAL = int(os.getenv("CHECK_INTERVAL", "60"))
LOOKBACK_MINUTES = int(os.getenv("LOOKBACK_MINUTES", "2"))
DB_HOST = os.getenv("CLICKHOUSE_HOST", "localhost")
DB_PORT = int(os.getenv("CLICKHOUSE_PORT", "8123"))
DB_USER = os.getenv("CLICKHOUSE_USER", "default")
DB_PASSWORD = os.getenv("CLICKHOUSE_PASSWORD", "")

# [파일 저장 설정]
RAW_PATH = os.getenv("INCIDENT_LOG_PATH", "~/network_incidents/detected_incidents.log")
INCIDENT_LOG_FILE = os.path.expanduser(RAW_PATH)

# 로그가 저장될 디렉토리가 없으면 자동으로 생성함.
os.makedirs(os.path.dirname(INCIDENT_LOG_FILE), exist_ok=True)

POD_REGEX = '-[a-f0-9]{8,10}-[a-z0-9]{5}$|-[a-z0-9]{5}$'

# 알람 상태 관리 캐시 {(패턴 키): 마지막 탐지 시간}
last_alerted_at = {}
# ==================================================

logging.basicConfig(level=logging.INFO, format="%(asctime)s [SOC-MONITOR] %(message)s")

def get_client():
    return clickhouse_connect.get_client(host=DB_HOST, port=DB_PORT, username=DB_USER, password=DB_PASSWORD)

def save_incident_to_file(content):
    """탐지된 요약 정보를 텍스트 파일에 기록함"""
    with open(INCIDENT_LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{datetime.now()}] {content}\n")

def archive_raw_logs(client, row):
    """탐지된 패턴과 일치하는 hubble의 원본 로그 전체를 network_incidents 테이블로 복사함"""
    archive_query = f"""
    INSERT INTO network_incidents
    SELECT * FROM hubble
    WHERE time >= now() - INTERVAL {LOOKBACK_MINUTES} MINUTE
      AND verdict IN ('FORWARDED', 'REDIRECTED')
      AND if(notEmpty(src_pod), '', src_ip) = '{row[0]}'
      AND replaceRegexpAll(src_pod, '{POD_REGEX}', '') = '{row[1]}'
      AND replaceRegexpAll(dest_pod, '{POD_REGEX}', '') = '{row[2]}'
      AND if(notEmpty(dest_pod), '', dest_ip) = '{row[3]}'
      AND dest_port = {row[4]}
      AND l4_protocol = '{row[5]}'
      AND traffic_direction = '{row[6]}'
    """
    client.command(archive_query)

def run():
    client = get_client()
    logging.info(f"Stateful Aggregation Detector (Fluentd Filtered) started. Logging to: {INCIDENT_LOG_FILE}")

    while True:
        try:
            # 인프라 노이즈(fluentd, hubble-relay)를 제외하고 베이스라인에 없는 이상 트래픽 조회
            query = f"""
            WITH normalized AS (
                SELECT
                    if(notEmpty(src_pod), '', src_ip) AS src_ip_fixed,
                    replaceRegexpAll(src_pod, '{POD_REGEX}', '') AS src_pod_prefix,
                    replaceRegexpAll(dest_pod, '{POD_REGEX}', '') AS dest_pod_prefix,
                    if(notEmpty(dest_pod), '', dest_ip) AS dest_ip_fixed,
                    dest_port,
                    l4_protocol,
                    traffic_direction,
                    any(src_namespace) as src_ns,
                    any(dest_namespace) as dst_ns,
                    max(time) as last_seen_time,
                    count() AS flow_count
                FROM hubble
                WHERE time >= now() - INTERVAL {LOOKBACK_MINUTES} MINUTE
                  AND verdict IN ('FORWARDED', 'REDIRECTED')
                  
                  -- [핵심] 쿼리 레벨에서 Fluentd 및 시스템 노이즈 차단 로직 강화
                  AND NOT (
                      src_pod_prefix = 'fluentd' 
                      OR dest_pod_prefix = 'fluentd'
                      OR src_pod_prefix = 'hubble-relay'
                  )
                GROUP BY src_ip_fixed, src_pod_prefix, dest_pod_prefix, dest_ip_fixed, dest_port, l4_protocol, traffic_direction
            )
            SELECT n.*
            FROM normalized n
            LEFT JOIN baseline_hubble b
              ON (n.src_pod_prefix != '' ? n.src_pod_prefix = b.src_pod : n.src_ip_fixed = b.src_ip)
             AND (n.dest_pod_prefix != '' ? n.dest_pod_prefix = b.dest_pod : n.dest_ip_fixed = b.dest_ip)
             AND n.l4_protocol = b.l4_protocol
             AND n.traffic_direction = b.traffic_direction
            WHERE b.src_pod IS NULL AND b.src_ip IS NULL
            ORDER BY n.flow_count DESC
            SETTINGS join_use_nulls = 1
            """
            
            rows = client.query(query).result_rows

            for row in rows:
                pattern_key = (row[0], row[1], row[2], row[3], row[4], row[5], row[6])
                last_seen = row[9]
                flow_count = row[10]

                if pattern_key in last_alerted_at:
                    if last_seen <= last_alerted_at[pattern_key]:
                        continue
                
                source = f"{row[7]}/{row[1]}" if row[1] else f"EXTERNAL:{row[0]}"
                target = f"{row[8]}/{row[2]}" if row[2] else f"EXTERNAL:{row[3]}"
                
                alert_msg = f"[ATTACK DETECTED] {source} -> {target}:{row[4]} | Count: {flow_count} | Last Seen: {last_seen}"
                
                logging.warning(alert_msg)
                save_incident_to_file(alert_msg)

                try:
                    archive_raw_logs(client, row)
                    logging.info(f" -> Raw logs archived to 'network_incidents' for pattern {pattern_key[1] or pattern_key[0]}")
                except Exception as archive_err:
                    logging.error(f"Archiving failed: {archive_err}")

                last_alerted_at[pattern_key] = last_seen

        except Exception as e:
            logging.error(f"Error: {e}")
            client = get_client()
            
        time.sleep(CHECK_INTERVAL)

if __name__ == "__main__":
    run()