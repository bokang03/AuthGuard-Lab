# AuthGuard Lab

비대면 금융 인증·서류 업로드 보안 게이트웨이와, LLM 자율 침투 도구 ARTEX 를 이용한 공격·방어·운영 시뮬레이터입니다.

- **Before:** ARTEX 로 웹쉘 위장 업로드, Log4Shell JNDI 인젝션, 자율 정찰 트래픽을 재현
- **After:** 4단계 파일 무력화 파이프라인 + JNDI 정규화 필터 + `artex_indicators.csv` 지문·행동 탐지
- **Operations:** Redis 위험 점수제 Step-up 정책으로 공격 방어율 vs 정상 고객 오탐률·UX 마찰률 최적점 검증

## 구조

| 경로 | 내용 |
|---|---|
| `auth-gateway/` | Java 21 + Spring Boot 3 + Spring Security + Redis |
| `legacy-php-target/` | 의도적으로 취약한 Nginx + PHP-FPM 대조군 |
| `mock-ldap-sink/` | JNDI 콜백 수신 전용 모의 LDAP (:1389) |
| `ops-runner/` | k6 혼합 부하 + 지표 집계 |
| `docs/` | ARTEX 결과 원본 CSV, 최종 리포트 |
| `.claude/` | AI 코딩 안전장치(Hooks)와 분석 플레이북(Skills) |

자세한 설계 규칙은 [`CLAUDE.md`](CLAUDE.md) 를 봅니다.

## 시작하기

```bash
# 0) 폴더 배치: workspace/ 아래 authguard-lab 과 artex-ko 를 나란히 둡니다
cd ..                                   # workspace/
git clone https://github.com/Aa-creat/artex artex-ko

# 1) 실험 환경 기동 (모든 포트는 127.0.0.1 에만 게시)
cd authguard-lab
cp .env.example .env
docker compose up -d --build

# 2) 게이트웨이 단독 빌드·테스트 (JDK 17 이상이면 실행 가능, JDK 21 이 없으면 Gradle 이 자동으로 내려받음)
cd auth-gateway && ./gradlew test        # Windows: gradlew.bat test

# 3) ARTEX 사후 점검 (복사하지 않고 상위 경로에서 실행)
python3 ../artex-ko/detections/triage/artex_host_triage.py --json
```

Before/After 비교는 `.env` 에 `AUTHGUARD_HARDENED=false` 를 넣어 방어 계층을 끈 상태와 켠 상태를 각각 돌려 봅니다.

## AI 코딩 안전장치 (`.claude/`)

| 종류 | 파일 | 역할 |
|---|---|---|
| Hook · PreToolUse | `hooks/safety-target-guard.py` | 로컬/사설 대역 밖을 향하는 네트워크·공격 명령과 `rm -rf /` 류 차단 (fail-closed) |
| Hook · PostToolUse | `hooks/verify-after-edit.sh` | `auth-gateway/src` 수정 직후 컴파일 + 보안 테스트, 실패 시 AI 에게 되돌려 줌 |
| Skill | `skills/artex-triage` | `/artex-triage` 읽기 전용 ARTEX 결과·호스트 점검 교차 분석 |
| Skill | `skills/policy-tuning` | `/policy-tuning` k6 실측값으로 정책 A·B·C 비교 리포트 작성 |

## ⚠️ 사용 범위

이 저장소와 ARTEX 는 **본인 소유 로컬 환경에서만** 사용합니다. 모든 서비스는 127.0.0.1 에만 바인딩되며,
외부 시스템을 대상으로 한 실행은 허용되지 않습니다.

---

## 출처 및 라이선스

이 프로젝트는 오픈소스 **ARTEX 한국어판**을 활용합니다.

- **출처:** https://github.com/Aa-creat/artex
- **라이선스:** GNU Affero General Public License v3.0 (AGPL-3.0)
- **가져온 파일:** `auth-gateway/src/main/resources/security/artex_indicators.csv`
  (원본 경로 `detections/indicators/artex_indicators.csv`, 커밋 `6f8e1b2` 기준, 수정 없이 복사).
  자세한 고지는 같은 폴더의 [`NOTICE.md`](auth-gateway/src/main/resources/security/NOTICE.md) 를 봅니다.
- ARTEX 본체와 `artex_host_triage.py` 는 이 저장소에 포함하지 않으며, 위 주소에서 별도로 클론한 `../artex-ko` 에서 실행합니다.
