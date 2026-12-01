# AuthGuard Lab 운영 리포트

> 아직 실측 데이터가 없습니다. `ops-runner` 로 부하 테스트를 실행한 뒤 `/policy-tuning` 으로 생성합니다.
> 이 파일의 수치는 반드시 `ops-runner/results/` 의 실제 결과에서 나와야 합니다.

## 1. Before / After 공격 결과

| 지표 | Before | After |
|---|---|---|
| 웹쉘 실행 건수 (`AUTHGUARD_WEBSHELL_EXECUTED`) | – | – |
| LDAP 콜백 건수 (`LDAP_CALLBACK`) | – | – |
| ARTEX 탐지 취약점 수 | – | – |

## 2. 정책 비교

| 정책 | 공격 방어율 | 정상 고객 오탐률 | UX 마찰률 | p95 (ms) |
|---|---|---|---|---|
| A 단순 차단 | – | – | – | – |
| B 느슨한 기준 | – | – | – | – |
| C 균형 Step-up | – | – | – | – |

## 3. 추천 임계치와 근거

(작성 예정)
