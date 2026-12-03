# corrAnalyScript

Kubernetes 환경에서 eBPF(Tetragon · Cilium Hubble)로 수집한 커널·네트워크 로그를 ClickHouse에서 연계 분석하기 위한 이상 탐지, 프로세스 계보 추적 및 타임라인 리포트 자동화 모듈입니다.

기존 OpenSearch 환경에서 이기종 로그 다중 조인 시 발생하던 지연과 메모리 부담을 줄이기 위해 분석 저장소를 ClickHouse로 전환하고 상관분석 쿼리를 재작성했습니다. (조회 응답 시간 `1.968s → 0.389s`, 약 5.06배 단축)

## 동작 흐름

```text
[Cilium Hubble] ──▶ ClickHouse (hubble)
                       │
                       ▼  (60초 주기 베이스라인 대조 · 노이즈 제외)
             detect_baseline.py ──▶ network_incidents (비인가 트래픽 격리)

[OpenSearch Detector Webhook]
       │
       ▼  (원본 doc_id → exec_id 추출 → tetragon 계보 조회)
   server.py (FastAPI · 4-워커 큐) ──▶ ~/alerts/*.txt (계보 경보)
       │
       ▼  (IP · 포트 · /dev/tcp 추출 · -10s ~ +120s 상관조회)
   summary.py ──▶ ~/summary/summary_report_*.md (타임라인 + 검증 SQL)
```

## 모듈 구성 (`clickhouse/`)

| 파일 | 역할 | 주요 구현 포인트 |
|---|---|---|
| `detect_baseline.py` | 네트워크 이상 탐지 및 원본 격리 | 60초 주기로 `hubble`과 정상 `baseline_hubble`을 대조해 미등록 플로우만 `network_incidents`에 저장. 배포 시 바뀌는 파드 접미어 정규화(`POD_REGEX`)와 `fluentd`·`hubble-relay` 제외 규칙을 쿼리 단계에 적용 |
| `server.py` | 경보 기반 프로세스 계보 추적 API | OpenSearch 경보 Webhook을 수신해 원본 문서에서 `exec_id`를 추출하고, 4-워커 큐로 ClickHouse `tetragon` 테이블을 조회해 부모-자식 실행 트리를 재구성 |
| `summary.py` | 상관 타임라인 리포트 생성 | 경보 로그에서 `/dev/tcp`·IP·포트·도메인을 추출하고 실행 시점 기준 `-10초 ~ +120초` 범위의 `network_incidents`를 매칭해 검증용 ClickHouse SQL이 포함된 Markdown 리포트 출력 |

## 검증 시나리오 (React2Shell RCE)

- 외부 노출 `web-service` 파드(Node.js)의 React2Shell RCE 초기 침투 시나리오에서 `/usr/local/bin/node → /bin/sh` 비정상 실행 계보를 `exec_id` 기준으로 추적해 초기 정찰(`id`, `/etc/shadow` 열람 시도), `nohup`·`/dev/tcp` 리버스 쉘, 자격증명 유출 흐름을 복원했습니다.
- 정상 베이스라인 대조를 통해 전체 트래픽에서 비인가 이상 트래픽 3,424건만 `network_incidents` 테이블로 격리했습니다.

## 필요 ClickHouse 테이블

- `tetragon`: 커널 프로세스·시스템콜 이벤트 (`exec_id`, `parent_exec_id`, `binary`, `arguments`, `time` 등)
- `hubble`: Cilium Hubble 네트워크 플로우 로그 (`src_pod`, `dest_pod`, `src_ip`, `dest_ip`, `dest_port`, `l4_protocol`, `traffic_direction`, `verdict`, `time`)
- `baseline_hubble`: 정상 기간 학습을 통해 등록된 화이트리스트 플로우 패턴
- `network_incidents`: 베이스라인 이탈이 탐지된 원본 네트워크 로그 격리 테이블

## 설치 및 실행

```bash
pip install -r requirements.txt
cp .env.example .env
# .env 값을 환경에 맞게 설정한 뒤 환경변수로 로드
```

```bash
# 1. 네트워크 이상 탐지 데몬
python clickhouse/detect_baseline.py

# 2. 프로세스 계보 추적 Webhook 서버 (기본 포트 5000)
python clickhouse/server.py

# 3. 상관 타임라인 Markdown 리포트 생성
python clickhouse/summary.py
```
