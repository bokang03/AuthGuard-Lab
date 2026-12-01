# ops-runner — 운영 시뮬레이션

| 경로 | 역할 |
|---|---|
| `k6/mixed-traffic.js` | 정상 90% + 공용 NAT 5% + 공격 5% 혼합 부하 |
| `report/aggregate.py` | k6 요약 JSON → 방어율·오탐률·UX 마찰률 집계 |
| `results/` | k6 결과 (git 에서 제외, `/policy-tuning` 이 읽음) |

정책 비교는 `.env` 의 `RISK_STEPUP_THRESHOLD` / `RISK_BLOCK_THRESHOLD` 를 바꿔 게이트웨이를 다시 띄운 뒤
`-e POLICY=A|B|C` 로 각각 실행합니다.

| 정책 | 설명 |
|---|---|
| A | 단순 차단 (Step-up 없이 낮은 임계치에서 바로 BLOCKED) |
| B | 느슨한 기준 (높은 임계치) |
| C | 균형 Step-up (중간 점수는 STEP_UP_REQUIRED) |
