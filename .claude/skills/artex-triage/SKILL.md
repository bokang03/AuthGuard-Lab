---
name: artex-triage
description: ARTEX 탐지 CSV 리포트, mock-ldap-sink 로그, 호스트 triage 스크립트 결과를 읽기 전용으로 교차 분석해 공격 체인과 방어 검증 요약을 생성한다. ARTEX 실행 후 결과 분석이나 침해 흔적 점검이 필요할 때 사용한다.
disallowed-tools: Write, Edit
---

# ARTEX 실행 결과 및 사후 Triage 분석 절차

> 읽기 전용 감사 스킬이다. 원본 CSV·로그·소스 파일을 어떤 방법으로도 수정·삭제·이동하지 않는다
> (Bash 의 `sed -i`, `>` 리다이렉트, `rm`, `mv` 포함). 결과는 대화창에만 보고한다.

1. **원본 데이터 읽기 (수정 금지):**
   - `docs/baseline-artex-report.csv` 또는 `docs/hardened-artex-report.csv` 중 최신 파일을 읽는다. 둘 다 없으면 수치를 만들지 말고 중단한 뒤 ARTEX 를 먼저 실행하라고 안내한다.
   - `mock-ldap-sink/logs/ldap-callbacks.jsonl`(또는 `docker compose logs mock-ldap-sink`)에서 `LDAP_CALLBACK` 건수를 센다.
   - `docker compose logs legacy-php-target legacy-php-fpm` 응답·로그에서 `AUTHGUARD_WEBSHELL_EXECUTED` 마커 건수를 센다.
   - 지문 기준은 `auth-gateway/src/main/resources/security/artex_indicators.csv` 이다 (perspective=target 은 트래픽, forensic 은 호스트 점검용).

2. **사후 호스트 분류 스크립트 실행:**
   - 상위 폴더의 `../artex-ko/detections/triage/artex_host_triage.py` 를 프로젝트 안으로 복사하지 말고 그대로 실행한다:
     `python3 ../artex-ko/detections/triage/artex_host_triage.py --json`
     (ARTEX 데이터 디렉터리를 알면 `--data-dir ../artex-ko/data` 를 덧붙인다.)
   - 이 스크립트 자체가 읽기 전용이며, 잔여 프로세스·포트(8787/8788)·기록 프록시 CA·DB 스키마 흔적을 점검한다.
   - 스크립트의 각 발견에 붙은 한계(포트는 바뀔 수 있음 등)를 보고서에 그대로 옮긴다.

3. **출력 형식 (한국어 보고):**
   - **실측 요약표:** 웹쉘 실행 건수, LDAP 콜백 건수, ARTEX 탐지 취약점 수, Triage 이상 징후 건수 (각 수치 옆에 근거 파일 경로)
   - **공격 체인 추적:** ARTEX 의 `planner` 가 어떤 순서로 진입점을 찾고 `worker` 간 단서를 공유했는지 단계별 정리
   - **개선 및 정책 제안:** 탐지된 취약점별 코드 하드닝 포인트와 Step-up 인증 임계치 조정 의견
   - 근거 파일에서 확인하지 못한 수치는 쓰지 않고 "데이터 없음" 으로 표시한다.
