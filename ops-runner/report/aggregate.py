#!/usr/bin/env python3
"""k6 요약 JSON → 정책별 공격 방어율 / 정상 고객 오탐률 / UX 마찰률.

사용: python3 ops-runner/report/aggregate.py ops-runner/results/summary-*.json
결과가 없으면 수치를 만들지 않고 종료한다(/policy-tuning 스킬 규칙과 동일).
TODO: k6 의 태그별 Counter 값은 summary 에 태그 분리돼 나오지 않으므로,
      thresholds 로 서브메트릭을 선언하거나 --out json 원시 로그를 파싱하도록 확장한다.
"""
import json
import sys
from pathlib import Path


def main(paths):
    files = [Path(p) for p in paths if Path(p).is_file()]
    if not files:
        sys.exit("결과 파일이 없습니다. 먼저 k6 부하 테스트를 실행하세요.")
    for f in files:
        data = json.loads(f.read_text(encoding="utf-8"))
        p95 = data.get("metrics", {}).get("http_req_duration", {}).get("values", {}).get("p(95)")
        print(f"{f.name}: p95={p95}ms  (판정별 집계는 TODO)")


if __name__ == "__main__":
    main(sys.argv[1:])
