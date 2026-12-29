# 아키텍처

## 경계

```txt
ESP32, Pico WH
  -> Mosquitto
  -> edge MQTT 수집, 10초 feature window ─┐
  -> edge 패킷 수집, 특징 추출 ───────────┤
                                          -> 탐지, Trust Score
                                          -> 방화벽 Worker (iptables)
모든 결과는 SQLite에 저장
  -> FastAPI 조회 API, 관리자 API
  -> React + Vite Dashboard
```

## Edge 계층

`edge/`는 Raspberry Pi에서 실행되는 수집과 판단, 차단을 담당합니다.

| 경로 | 역할 |
| --- | --- |
| `edge/mqtt` | `iot/+/sensor` 구독, topic과 payload 검증, 메시지 저장 |
| `edge/packet` | tcpdump로 10초 단위 패킷 수집 |
| `edge/features` | MQTT와 패킷의 10초 feature window 생성 |
| `edge/detection` | 규칙 기반 탐지, Isolation Forest 추론 |
| `edge/trust` | Trust Score 변경, 격리 이력, 방화벽 규칙 적용과 해제, 기기 복구 |
| `edge/orchestration` | 탐지와 Trust Score 단계를 순서대로 실행 |
| `edge/gateway` | CPU, 메모리, 디스크, 온도, 네트워크 상태 수집 |
| `edge/maintenance` | 계획 정비 전후의 서비스 중지와 재개 |

운영 환경에서는 `infra/systemd/`의 유닛으로 실행합니다.

## 백엔드 계층

`backend/`는 `/api` 아래에 조회 API와 관리자 명령 API를 제공합니다. 관리자 API는 기기 등록과 정책 변경, 방화벽 해제 요청, 기기 복구 등을 처리합니다. 탐지나 Trust Score 계산은 `edge/`에만 두고, backend에서 iptables를 직접 실행하지 않습니다. 전체 목록은 [API 명세](api-spec.md)에 있습니다.

## 데이터 계층

SQLite schema는 `db/migrations/`와 `db/migration_runner.py`로 관리합니다. 생성된 DB 파일은 `backend/data/iot_security.db`에 위치하며 Git에 올리지 않습니다.

## 프론트엔드 계층

`frontend/`는 React + Vite 기반 대시보드입니다. FastAPI의 `/api`를 호출해 기기 상태, MQTT 로그, 탐지 이벤트, 패킷 트래픽, 격리 이력, 게이트웨이 상태를 표시하고, 기기 등록과 정책 변경, 차단 해제, 기기 복구를 요청합니다.
