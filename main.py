from fastapi import FastAPI, Request
from opensearchpy import OpenSearch
import requests
import datetime
import sys

app = FastAPI()

# --- [환경 설정] ---
OS_URL = "https://localhost:9200"
OS_AUTH = ('admin', 'Aadmin123!')
SLACK_URL = "YOUR_SLACK_URL"

client = OpenSearch(
    hosts=[OS_URL],
    http_auth=OS_AUTH,
    use_ssl=True,
    verify_certs=False,
    ssl_assert_hostname=False,
    ssl_show_warn=False
)

def get_attack_timeline(pod_name, src_ip, dst_ip, src_port, trigger_time):
    """
    네트워크 세션 식별자를 기반으로 Handshake부터 Termination까지의 
    전체 Flow와 해당 시점의 프로세스 로그를 통합합니다.
    """
    # 1. 해당 세션의 전체 Hubble 로그 조회 (시차 고려 ±5분 범위)
    hubble_query = {
        "size": 50,
        "query": {
            "bool": {
                "filter": [
                    {"range": {"flow.time": {"gte": f"{trigger_time}||-5m", "lte": f"{trigger_time}||+2m"}}},
                    {"term": {"flow.source.pod_name.keyword": pod_name}},
                    {"term": {"flow.IP.source.keyword": src_ip}},
                    {"term": {"flow.IP.destination.keyword": dst_ip}},
                    {"term": {"flow.l4.TCP.source_port": src_port}}
                ]
            }
        },
        "sort": [{"flow.time": {"order": "asc"}}]
    }
    
    print(f"[*] Extracting Hubble Session Flow... (Port: {src_port})", flush=True)
    h_res = client.search(index="k8s-hubble-*", body=hubble_query)
    h_logs = [hit['_source'] for hit in h_res['hits']['hits']]

    # 2. 세션의 실제 시작(SYN)과 마지막 활동 시간 파악
    if h_logs:
        start_t = h_logs[0]['flow']['time']
        end_t = h_logs[-1]['flow']['time']
    else:
        start_t = f"{trigger_time}||-2m"
        end_t = f"{trigger_time}||+1m"

    # 3. 해당 시간 범위 내의 Tetragon 프로세스 행위 조회
    tetra_query = {
        "size": 50,
        "query": {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": start_t, "lte": end_t}}},
                    {"term": {"process_exec.process.pod.name.keyword": pod_name}}
                ]
            }
        },
        "sort": [{"@timestamp": {"order": "asc"}}]
    }
    
    print(f"[*] Extracting Tetragon Process Timeline... (Range: {start_t} ~ {end_t})", flush=True)
    t_res = client.search(index="k8s-tetragon-*", body=tetra_query)
    t_logs = [hit['_source'] for hit in t_res['hits']['hits']]

    # 4. 이기종 로그 통합 및 시간순 정렬
    combined_timeline = []
    for log in h_logs:
        combined_timeline.append({
            "time": log['flow']['time'],
            "layer": "NETWORK",
            "event": log['flow'].get('Summary', 'TCP Flow Active')
        })
    for log in t_logs:
        p = log['process_exec']['process']
        combined_timeline.append({
            "time": log['@timestamp'],
            "layer": "PROCESS",
            "event": f"EXEC: {p['binary']} {p.get('arguments', '')}"
        })
    
    # 시간순 정렬
    combined_timeline.sort(key=lambda x: x['time'])
    return combined_timeline

@app.post("/hubble-alert")
async def handle_alert(request: Request):
    try:
        payload = await request.json()
        now_utc = datetime.datetime.now(datetime.timezone.utc)

        # 모니터에서 전달받은 핵심 필드 추출
        pod_name = payload.get("pod_name", "N/A")
        trigger_time = payload.get("event_time", now_utc.isoformat())
        src_ip = payload.get("src_ip")
        dst_ip = payload.get("dst_ip")
        src_port = payload.get("src_port")

        print(f"\n[!] Forensic Alert Received: {pod_name} (Session: {src_ip}->{dst_ip}:{src_port})", flush=True)

        # 1. 포렌식 타임라인 재구성 (SYN -> 악성행위 -> FIN)
        full_flow = get_attack_timeline(pod_name, src_ip, dst_ip, src_port, trigger_time)

        # 2. OpenSearch 인덱싱 (HETEROGENEOUS_CORRELATION -> FORENSIC_FLOW_ANALYSIS로 고도화)
        incident_doc = {
            "timestamp": now_utc.isoformat(),
            "event_time": trigger_time,
            "pod_name": pod_name,
            "type": "FORENSIC_FLOW_ANALYSIS",
            "session_info": {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port
            },
            "flow_event_count": len(full_flow),
            "attack_timeline": full_flow,  # 시간순으로 정렬된 통합 타임라인
            "raw_evidence": {
                "hubble_summary": f"{len([f for f in full_flow if f['layer'] == 'NETWORK'])} logs",
                "tetragon_summary": f"{len([f for f in full_flow if f['layer'] == 'PROCESS'])} logs"
            }
        }
        
        res = client.index(index="hubble-incidents", body=incident_doc, refresh=True)
        print(f"[*] Forensic Report Indexed: {res['result']}", flush=True)

        # 3. 슬랙 알람 (타임라인 요약 포함)
        process_summary = "N/A"
        processes = [f['event'] for f in full_flow if f['layer'] == 'PROCESS']
        if processes:
            process_summary = processes[-1] # 가장 최근 실행 프로세스

        slack_payload = {
            "text": (
                f"🚨 *[Forensic] 공격 전체 Flow 분석 완료* 🚨\n"
                f"*대상 파드:* `{pod_name}`\n"
                f"*세션 정보:* `{src_ip} -> {dst_ip}:{src_port}`\n"
                f"*타임라인:* 총 {len(full_flow)}개의 연관 이벤트 병합됨\n"
                f"*최근 프로세스:* `{process_summary}`\n"
                f"🔍 *포렌식 리포트:* OpenSearch `hubble-incidents` 대시보드 확인"
            )
        }

        slack_res = requests.post(SLACK_URL, json=slack_payload, timeout=5)
        print(f"[*] Slack Response: {slack_res.status_code}", flush=True)

    except Exception as e:
        print(f"[!] Critical Error: {e}", file=sys.stderr, flush=True)

    return {"status": "success"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8080)
