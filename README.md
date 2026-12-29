# 제로 트러스트 기반 IoT 엣지 보안 시스템

한 번 등록된 IoT 기기라도 계속 지켜보고, 이상한 통신을 보내면 신뢰점수를 깎아 차단하는 Raspberry Pi 서버입니다. 수집, 탐지, 점수 계산, 차단이 모두 Raspberry Pi 5 한 대에서 돌아갑니다.

한이음 드림업 2026 장려상 · 5인 팀 · 2026.04 ~ 2026.11

시험 환경은 Raspberry Pi 5(서버), Raspberry Pi 4(공격 시험용), ESP32 두 대, Pico WH와 BME280 센서, 공유기로 구성했습니다.

## 주요 기능

| 영역 | 내용 |
| --- | --- |
| 수집 | MQTT 메시지와 네트워크 패킷을 10초 단위로 모아 특징을 계산 |
| 탐지 | 규칙 기반 탐지, Isolation Forest 이상 탐지 |
| 신뢰점수 | 탐지 결과에 따라 기기별 점수를 깎고, 30점 미만이면 격리 |
| 차단과 복구 | iptables로 격리된 기기를 차단. 관리자가 규칙을 해제하고 기기를 복구 |
| 기기 관리 | 기기 등록, 기기별 탐지 기준과 AI 적용 방식 설정 |
| 서버 상태 | CPU, 메모리, 디스크, 온도, 네트워크 사용량 수집 |
| 대시보드 | 기기, 이벤트, 패킷, 격리 이력, 서버 상태 조회와 관리 |

## 대시보드

| 기기 관리 | 신뢰점수 이력 |
| :---: | :---: |
| <img src="docs/images/dashboard-devices.png" width="420" alt="ESP32 두 대와 Pico의 신뢰점수와 방화벽 상태가 보이는 기기 관리 화면"> | <img src="docs/images/dashboard-trust-history.png" width="420" alt="신뢰점수가 100점에서 75, 65, 45, 25점으로 내려간 기록"> |

시험 환경의 실제 Raspberry Pi에 연결해 2026년 10월에 찍은 화면입니다. ESP32 한 대(`esp32_02`)가 다른 기기의 ID로 메시지를 보내는 등 이상한 통신을 하자 신뢰점수가 100점에서 25점까지 내려갔고, 30점 아래로 떨어져 격리됐습니다. 아래 격리 이력의 26번이 그 기록이며, 이후 차단을 해제했습니다.

<img src="docs/images/dashboard-isolation-history.png" alt="esp32_02가 격리됐다가 차단이 해제된 기록이 보이는 격리 이력 화면">

## 동작 흐름

```mermaid
flowchart TD
    D["ESP32, Pico WH"] --> B["Mosquitto"]
    B --> S["MQTT 메시지 저장"]
    S --> F["10초 단위 집계"]
    D --> C["패킷 수집 (tcpdump)"]
    C --> E["패킷 특징 추출"]
    F --> O["탐지, 신뢰점수 계산"]
    E --> O
    O -->|30점 미만| W["방화벽 Worker"]
    W --> I["iptables INPUT 차단"]
    O --> DB[("SQLite")]
    DB --> A["FastAPI"]
    A --> R["React 대시보드"]
```

수집과 탐지 결과는 모두 SQLite에 저장합니다. 탐지와 격리 판단은 `edge/`가 맡고, `backend/`는 조회와 관리자 명령을 처리합니다.

## 탐지 기준

아래 값은 기본값이며, 일부는 기기별 정책으로 바꿀 수 있습니다.

| 이벤트 | 기준 | 감점 |
| --- | --- | ---: |
| `DEVICE_ID_MISMATCH` | topic과 payload의 기기 ID가 다름 | 25 |
| `BROKER_DOS_SUSPECTED` | 10초 동안 브로커로 보낸 SYN 10개 초과, MQTT 패킷 20개 초과 | 25 |
| `ABNORMAL_PUBLISH_RATE` | 10초 동안 메시지 15건 초과 | 20 |
| `ABNORMAL_TOPIC` | 10초 동안 허용되지 않은 topic 3건 이상 | 20 |
| `PACKET_RATE_ANOMALY` | 초당 패킷 10개 초과 | 20 |
| `BYTE_RATE_ANOMALY` | 초당 2,500바이트 초과 | 20 |
| `PORT_SCAN` | 10초 동안 목적지 포트 5개 초과, SYN 5개 초과 | 20 |
| `LARGE_PAYLOAD` | payload 5,120바이트 초과 | 15 |
| `MALFORMED_PAYLOAD` | 10초 동안 깨진 payload 3건 이상 | 10 |
| `UNKNOWN_DEVICE` | 등록되지 않은 기기 | 없음 |

메시지 간격이 짧다는 이유만으로는 감점하지 않습니다. 밀려 있던 정상 메시지가 한꺼번에 저장되면 간격이 짧게 기록될 수 있기 때문입니다.

AI가 찾은 이상은 `TRUST_AI_MODE`에 따라 다르게 처리합니다. `observe`에서는 경고만 남기고, `enforce`에서는 점수에 반영합니다. 실제 기기 시험은 `observe`로 진행했습니다.

자세한 기준: [MQTT 규칙](docs/rule-policy.md), [Packet Isolation Forest](docs/packet-if-runbook.md)

## 신뢰점수와 차단

| 점수 | 상태 |
| --- | --- |
| 80 ~ 100 | `normal` |
| 60 ~ 79 | `warning` |
| 30 ~ 59 | `danger` |
| 0 ~ 29 | `isolated` |

모든 기기는 100점에서 시작합니다. 같은 원인으로 생긴 이벤트는 대표 하나만 반영하고, 10초 구간마다 최대 30점까지만 깎습니다.

차단 범위는 `FIREWALL_AUTO_SCOPE`로 정합니다.

- `MQTT_IPV4_TCP_1883`(기본값): MQTT 포트만 차단
- `PI_INPUT_IPV4_ALL`: 기기에서 Raspberry Pi로 들어오는 IPv4 통신을 모두 차단

IPv6와 기기끼리 주고받는 통신은 차단하지 않습니다.

## 실제 기기 시험

ESP32 한 대를 차단하고 해제하면서 네 가지 통신을 확인했습니다.

| 단계 | MQTT | HTTP | UDP | ICMP |
| --- | --- | --- | --- | --- |
| 차단 전 | 통신 | 통신 | 통신 | 통신 |
| MQTT 규칙만 적용 | 차단 | 통신 | 통신 | 통신 |
| 전체 IPv4 규칙 적용 | 차단 | 차단 | 차단 | 차단 |
| 모두 해제 | 통신 | 통신 | 통신 | 통신 |

MQTT를 먼저 막고 전체로 넓히던 방식으로 시험한 결과입니다. 지금은 `PI_INPUT_IPV4_ALL`이면 처음부터 규칙 하나로 전체를 막습니다.

시험 기록: [기기 차단과 해제](docs/phase9-pi-input-isolation-validation-20261026.md), [패킷 탐지](docs/packet-runtime-validation-2026-08-25.md)

## 실행 방법

Raspberry Pi 5(Raspberry Pi OS 64-bit)와 Python 3.10에서 시험했습니다. Mosquitto와 패킷 수집, 방화벽 설정은 [Raspberry Pi 설정](docs/raspberry-pi-setup.md)과 아래 운영 문서를 참고해 주세요.

### 설치와 DB 준비

```bash
git clone https://github.com/hanium-iot-security/iot-edge-zero-trust.git
cd iot-edge-zero-trust

python -m venv venv
source venv/bin/activate      # Windows PowerShell: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env

python db/create_tables.py
python db/seed_devices.py
```

### 수집과 탐지

각각 다른 터미널에서 실행합니다.

```bash
python edge/mqtt/subscriber.py
```

```bash
# --bootstrap은 새 DB에서 처음 한 번만 실행
python -m edge.features.run_mqtt_feature_builder \
  --bootstrap --confirm BOOTSTRAP-MQTT-FEATURE-CHECKPOINT
python -m edge.features.run_mqtt_feature_builder --loop
```

```bash
python -m edge.orchestration.run_detection_orchestrator --loop
```

기본 설정에서는 MQTT 규칙 탐지만 실행합니다. 패킷과 AI 탐지는 `.env`의 `ORCHESTRATOR_ENABLED_STAGES`에서 켭니다.

### API와 대시보드

```bash
uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload
```

```bash
cd frontend
cp .env.example .env
npm install
npm run dev
```

`--reload`는 로컬 개발용입니다. 운영 환경에서는 `infra/systemd/`의 서비스로 실행하며, API는 `iot-edge-api.service`가 맡습니다. 설치와 되돌리기 순서는 `docs/phase4-api-deployment-runbook.md`에 있습니다.

### 테스트

```bash
pip install -r requirements-dev.txt
pytest -q tests backend/tests

cd frontend
npm test
```

## 폴더 구조

```txt
edge/       수집, 특징 계산, 탐지, 신뢰점수, 방화벽
backend/    FastAPI 서버
frontend/   React + Vite 대시보드
ai/         Isolation Forest 학습과 평가
firmware/   ESP32, Pico WH 펌웨어
attacks/    공격 시험 스크립트
infra/      systemd, Mosquitto, sudoers 설정
db/         SQLite 마이그레이션
tests/      테스트
docs/       문서
```

공격 시험 스크립트는 직접 관리하는 시험 환경에서만 사용합니다. 시나리오는 [공격 시나리오](docs/test-scenarios.md)에 있습니다.

## 문서

| 분류 | 문서 |
| --- | --- |
| 명세 | [API](docs/api-spec.md), [DB](docs/db-schema.md) |
| 설치와 운영 | [Raspberry Pi 설정](docs/raspberry-pi-setup.md), [API 배포](docs/phase4-api-deployment-runbook.md), [시간 동기화](docs/systemd-time-sync-startup-runbook.md), [서버 상태 수집](docs/gateway-metrics-runbook.md) |
| 패킷 | [패킷 수집](docs/packet-capture-runbook.md), [특징 추출](docs/packet-feature-runbook.md) |
| 차단과 복구 | [방화벽 Worker](docs/firewall-runbook.md), [전체 IPv4 차단](docs/direct-ipv4-isolation.md), [기기 복구](docs/baseline-recovery-runbook.md), [DB 백업](docs/db-backup-restore.md) |
| MQTT 보안 | [기기별 계정과 접근 권한](infra/mosquitto/README.md) |
| 협업 | [팀 규칙](docs/team-rules.md) |
