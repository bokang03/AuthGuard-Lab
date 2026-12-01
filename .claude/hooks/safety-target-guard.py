#!/usr/bin/env python3
"""[PreToolUse:Bash] 외부 대상 공격·파괴적 명령 원천 차단.

종료 코드 2 = Claude Code 가 도구 실행을 막고 stderr 를 AI 에게 전달한다.
fail-closed: 입력 파싱 등 이 스크립트 자체에서 예외가 나도 exit 2 로 차단한다.
"""
import ipaddress
import json
import re
import sys

ALLOWED_HOSTS = (
    "localhost",
    "auth-gateway", "legacy-php-target", "legacy-php-fpm", "mock-ldap-sink", "redis", "artex-postgres",
    # 빌드·의존성 받기용
    "github.com", "repo.maven.apache.org", "repo1.maven.org", "plugins.gradle.org",
    "services.gradle.org", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org",
)

# 네트워크 요청·공격 도구 (단어 단위로 매칭해 'artex_indicators.csv' 같은 경로명은 걸리지 않게 함)
NET_TOOLS = re.compile(r"(?<![\w./-])(curl|wget|http|https|k6|artex|nmap|ncat|nc|sqlmap|nuclei|python3?|py)(?![\w-])")

# rm -rf 의 대상이 루트·상위·홈·드라이브 루트인 경우
DESTRUCTIVE_RM = re.compile(
    r"\brm\s+(?:-{1,2}[\w-]+\s+)*(?:/\*?|\.\.(?:/\S*)?|~/?|\$HOME/?|[A-Za-z]:[\\/]?\*?)(?:\s|$|;|&|\|)"
)
URL_HOST = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^@/\s\"']*@)?(\[[^\]]+\]|[^/:\s\"'?#]+)")
BARE_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


def block(msg: str) -> None:
    print(f"[Safety Guard] {msg}", file=sys.stderr)
    sys.exit(2)


def host_allowed(host: str) -> bool:
    host = host.strip("[]").lower()
    try:
        ip = ipaddress.ip_address(host)
        # 루프백(127.0.0.0/8, ::1), 사설망(10/8, 172.16/12, 192.168/16), 0.0.0.0 만 허용
        return ip.is_loopback or ip.is_private or ip.is_unspecified
    except ValueError:
        pass
    return any(host == a or host.endswith("." + a) for a in ALLOWED_HOSTS)


def main() -> None:
    data = json.load(sys.stdin)
    cmd = data.get("tool_input", {}).get("command", "") or ""

    # 1. 파괴적 명령 차단
    if DESTRUCTIVE_RM.search(cmd) or "--no-preserve-root" in cmd:
        block("루트·상위·홈 디렉터리 강제 삭제 명령은 차단됩니다.")

    # 2. 네트워크 도구가 외부 대역을 향하는지 검사 (URL 호스트 + 맨 IP 모두)
    if NET_TOOLS.search(cmd):
        targets = URL_HOST.findall(cmd) + BARE_IPV4.findall(cmd)
        for host in targets:
            if not host_allowed(host):
                block(f"허용되지 않은 외부 대상({host}) 호출이 감지되어 실행을 차단합니다. "
                      "로컬 실험 대상(127.0.0.1, compose 서비스명)만 허용됩니다.")
    sys.exit(0)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:  # fail-closed
        block(f"안전 검사 중 오류가 나서 차단합니다: {e!r}")
