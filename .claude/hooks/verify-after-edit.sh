#!/usr/bin/env bash
# [PostToolUse:Edit|Write] auth-gateway 소스 수정 직후 컴파일 + 보안 필터 테스트.
# 실패하면 exit 2 → stderr 가 AI 에게 전달돼 스스로 고치게 한다. (exit 1 은 AI 에게 보이지 않음)
set -uo pipefail

INPUT=$(cat)
FILE_PATH=$(printf '%s' "$INPUT" | { python3 -c "import sys,json;print(json.load(sys.stdin).get('tool_input',{}).get('file_path',''))" 2>/dev/null \
  || python -c "import sys,json;print(json.load(sys.stdin).get('tool_input',{}).get('file_path',''))" 2>/dev/null; })
FILE_PATH=${FILE_PATH//\\//}   # Windows 경로(C:\...\auth-gateway\src\...) 정규화

# auth-gateway 소스·빌드 파일이 수정된 경우에만 실행
case "$FILE_PATH" in
  *auth-gateway/src/*|*auth-gateway/build.gradle|*auth-gateway/settings.gradle) ;;
  *) exit 0 ;;
esac

cd "$CLAUDE_PROJECT_DIR/auth-gateway" || exit 0
if ! OUT=$(sh ./gradlew test --quiet 2>&1); then
  {
    echo "[Verify Hook] auth-gateway 컴파일 또는 보안 테스트 실패 ($FILE_PATH 수정 직후). 수정한 코드를 즉시 점검하세요."
    printf '%s\n' "$OUT" | grep -vE '^(Picked up|$)' | tail -40
  } >&2
  exit 2
fi
exit 0
