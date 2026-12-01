# CLAUDE.md — AuthGuard Lab × ARTEX-KO 프로젝트 마스터 지침서

## 1. 프로젝트 정의 (What & Why)
- **프로젝트명:** AuthGuard Lab (비대면 금융 인증·서류 업로드 보안 게이트웨이 및 AI 자율 공격 방어·운영 시뮬레이터)
- **핵심 목표:**
  1. LLM 멀티 에이전트 자율 침투 도구인 **`artex-ko`**를 로컬 격리 환경에 구축해, 비대면 신분증 업로드 및 로그인 API 대상 **3대 공격(PHP/JSP 웹쉘 위장 업로드, Log4Shell JNDI 인젝션, ARTEX 자율 정찰·변형 트래픽)**을 실제 AI 에이전트 공격 체인으로 재현한다 (`Before`).
  2. **4단계 파일 무력화 파이프라인**, **JNDI 정규화 필터**, **`artex_indicators.csv` 기반 지문·행동 탐지 계층**을 구현해 공격 체인을 원천 차단한다 (`After`).
  3. 단순 IP 영구 차단이 정상 고객 이탈(오탐)을 유발하는 문제를 해결하기 위해, Redis 기반 **위험 점수제 Step-up 추가인증 정책(통과 / 추가인증 / 차단)**을 운영하고 **공격 방어율 vs 정상 고객 오탐률·UX 마찰률**의 최적 임계치를 데이터로 검증한다 (`Operations`).

---

## 2. 전체 아키텍처 및 디렉터리 구조
`artex-ko`는 `AGPL-3.0` 라이선스이므로, `AuthGuard Lab` 애플리케이션 코드와 섞이지 않도록 이 저장소 **바깥의 형제 폴더(`../artex-ko`)**에 별도로 클론·빌드하여 로컬 루프백(`127.0.0.1`) 네트워크로만 연동한다.
- 사용 레포: **`Aa-creat/artex`** (ARTEX 한국어판, https://github.com/Aa-creat/artex) 를 `../artex-ko` 이름으로 클론한다.
- 이 저장소로 가져오는 것은 `artex_indicators.csv` **한 파일뿐**이다 (`auth-gateway/src/main/resources/security/`, 출처·라이선스는 같은 폴더 `NOTICE.md` 와 `README.md` 하단에 명시).
- `artex_host_triage.py` 는 복사하지 않고 `python3 ../artex-ko/detections/triage/artex_host_triage.py` 로 상위 경로에서 실행한다.
- Docker Hub 의 `autumn27/artex` 이미지는 내려가 있으므로(2026-10-09 기준), ARTEX 는 `../artex-ko` 에서 소스로 단일 바이너리를 빌드해 실행한다.

```text
workspace/
├── artex-ko/                       # Aa-creat/artex 클론 (별도 git, 이 저장소와 완전 분리, AGPL-3.0)
│   ├── artex                       # 빌드된 Go 단일 바이너리 (Next.js UI 내장)
│   ├── start.sh                    # 실행 스크립트
│   └── detections/
│       ├── indicators/artex_indicators.csv
│       └── triage/artex_host_triage.py
└── authguard-lab/                  # 메인 프로젝트 레포지토리 (이 저장소)
    ├── CLAUDE.md                   # 본 마스터 지침서 (AI 에이전트 및 개발자 공통 규칙)
    ├── .claude/
    │   ├── settings.json           # Hooks 등록
    │   ├── hooks/                  # safety-target-guard.py (PreToolUse), verify-after-edit.sh (PostToolUse)
    │   └── skills/                 # /artex-triage, /policy-tuning
    ├── docker-compose.yml          # auth-gateway, legacy-php-target, mock-ldap-sink, redis
    ├── auth-gateway/               # Java 21 + Spring Boot 3 + Spring Security + Redis (Gradle)
    │   └── src/main/resources/security/artex_indicators.csv   # ../artex-ko 에서 복사한 유일한 파일
    ├── legacy-php-target/          # Nginx + PHP-FPM (웹쉘 실행 대조군 샌드박스)
    ├── mock-ldap-sink/             # Python 모의 LDAP 콜백 수신 서버 (:1389)
    ├── ops-runner/                 # k6 정상/NAT 부하 스크립트 + 지표 집계 리포트 생성기
    └── docs/
        ├── baseline-artex-report.csv  # Before 모드 ARTEX 탐지 결과 원본
        ├── hardened-artex-report.csv  # After 모드 ARTEX 재실행 결과 원본
        └── report.md                  # 정책별 차단율·오탐률·UX 마찰률 최종 운영 리포트
```
