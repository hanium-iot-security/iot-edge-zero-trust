# Trust Score 정책

Trust Score 처리는 `edge/trust`에서 실행합니다.

```txt
초기값: 100
최소값: 0
최대값: 100

80-100: normal
60-79: warning
30-59: danger
0-29: isolated
격리 조건: trust_score < 30
```

격리 상태와 격리 이력 action은 다음처럼 구분합니다.

```txt
status: isolated
action: ISOLATED
```

`devices.status`는 현재 기기 상태이므로 소문자 `isolated`를 사용합니다.
`isolation_history.action`은 격리 이력 action 코드이므로 대문자 `ISOLATED`를 사용합니다.
격리 해제와 기기 복구는 [기기 복구 문서](baseline-recovery-runbook.md)를 따릅니다.

환경 변수:

```env
INITIAL_TRUST_SCORE=100
ISOLATION_THRESHOLD=30
```

같은 window 규칙: 하나의 분석 window에서 여러 이벤트가 발생하면 다음 순서로 점수를 계산합니다.

1. 같은 원인(`incident_family`)의 규칙 이벤트는 감점이 가장 큰 대표 하나만 반영합니다.
2. 원인이 다른 규칙 이벤트의 감점은 더합니다.
3. 점수를 깎는 규칙 이벤트가 없을 때만 AI 이벤트 하나를 반영합니다(`enforce` 기준, 최대 -15).
4. 한 window의 감점은 최대 -30입니다.

원인별 분류와 처리 순서는 [Phase 4 Trust Policy](phase4-trust-policy.md)에 있습니다.

## 격리 이후 Trust Score 정책

기기가 `isolated` 상태가 된 이후에는 추가 보안 이벤트가 발생하더라도 Trust Score를 추가 감점하지 않습니다.

추가 이벤트는 `detection_events`에 계속 저장하여 이상 행위 추적성은 유지하되, `devices.trust_score`는 최초 격리 시점의 점수로 고정합니다.

`isolation_history`는 최초로 `isolated` 상태에 진입한 시점에만 1회 저장합니다.

이미 `isolated`인 기기의 후속 이벤트는 점수에 반영하지 않고 `processing_reason = ALREADY_ISOLATED`로 처리 완료합니다.

이벤트별 Trust Score 변화량은 `severity`가 아니라 `event_type` 기준으로 고정합니다. `severity`는 API와 대시보드 표시용으로 사용합니다.

| event_type | score_delta | 비고 |
| --- | ---: | --- |
| `DEVICE_ID_MISMATCH` | -25 | 기기 신원 불일치 |
| `ABNORMAL_PUBLISH_RATE` | -20 | 10초 Window의 `publish_count >` 당시 기기 정책 `publish_count_max` |
| `ABNORMAL_TOPIC` | -20 | 허용되지 않은 topic 접근 |
| `BROKER_DOS_SUSPECTED` | -25 | 브로커로 향한 SYN과 MQTT 패킷 과다 |
| `PACKET_RATE_ANOMALY` | -20 | 초당 패킷 수 초과 |
| `BYTE_RATE_ANOMALY` | -20 | 초당 바이트 수 초과 |
| `PORT_SCAN` | -20 | 여러 목적지 포트로 SYN 전송 |
| `LARGE_PAYLOAD` | -15 | payload 크기 초과 |
| `AI_ANOMALY`, `AI_PACKET_ANOMALY` | -15 | Isolation Forest 이상 탐지, `TRUST_AI_MODE=enforce` 기준. `observe`에서는 경고만 기록 |
| `MALFORMED_PAYLOAD` | -10 | 깨진 JSON 또는 필수 필드 누락 |
| `UNKNOWN_DEVICE` | 0 | Trust Score 계산 대상 아님 |

예시:

```txt
DEVICE_ID_MISMATCH -25
ABNORMAL_PUBLISH_RATE -20
AI_ANOMALY -15
```

앞의 두 이벤트는 원인이 달라 합계가 `-45`이지만 window 한도에 따라 `-30`만 적용합니다. 규칙 이벤트가 점수를 깎았으므로 `AI_ANOMALY`는 반영하지 않습니다.

Trust Score DB 갱신은 Phase 4/v2 Orchestrator의 Trust 단계에서 수행합니다.

```bash
python -m edge.orchestration.run_detection_orchestrator --once
```
