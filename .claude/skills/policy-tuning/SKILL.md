---
name: policy-tuning
description: k6 혼합 부하 테스트 결과 로그를 파싱해 Policy A(단순 차단), Policy B(느슨한 기준), Policy C(균형 Step-up)의 공격 방어율, 정상 고객 오탐률, UX 마찰률을 비교하고 docs/report.md를 생성한다.
allowed-tools: Read, Bash, Write
---

# Step-up 인증 정책 트레이드오프 분석 및 리포트 생성

1. **실측 로그 수집:**
   - `ops-runner/results/` 의 최신 `summary-<A|B|C>-*.json`(k6 `handleSummary` 출력)과 `auth-gateway` 의 보안 감사 로그를 읽는다.
   - 로그 파일이 존재하지 않으면 임의 수치를 생성하지 말고 즉시 중단한 뒤, 먼저 부하 테스트를 실행하라고 안내한다:
     `k6 run -e BASE_URL=http://127.0.0.1:8080 -e POLICY=C ops-runner/k6/mixed-traffic.js`
   - 정책 A·B·C 중 결과가 없는 정책은 표에 "미실행" 으로 남긴다.
   - 집계에는 `python3 ops-runner/report/aggregate.py ops-runner/results/summary-*.json` 을 우선 사용한다.

2. **3대 핵심 지표 산출:** (판정 값은 게이트웨이 `RiskDecision` 이름과 같다: `NORMAL` / `STEP_UP_REQUIRED` / `BLOCKED`, 400 거부는 `REJECTED`)
   - **공격 방어율(Recall):** 공격(`group=attack`) 요청 중 `BLOCKED` 또는 `REJECTED`(무력화) 비율
   - **정상 고객 오탐률(FP Rate):** 정상(`normal`) 및 공용 NAT(`nat`) 사용자 요청 중 `BLOCKED` 된 비율
   - **UX 마찰률(Friction Rate):** 정상 사용자 요청 중 `STEP_UP_REQUIRED` 비율 및 `http_req_duration` `p95`(ms)
   - 각 수치 옆에 출처 파일명을 적는다.

3. **산출물 저장 (`docs/report.md`):**
   - `docs/report.md` 의 기존 표 형식을 유지해 Policy A·B·C 비교 표를 채운다.
   - **금융 서비스에서 고객 이탈을 최소화하면서 AI 자율 공격을 막기 위한 최종 추천 임계치 및 근거**를 인증 서비스 기획자 관점으로 작성한다.
   - `docs/report.md` 외의 파일, 특히 `ops-runner/results/` 원본과 `docs/*-artex-report.csv` 는 수정하지 않는다.
