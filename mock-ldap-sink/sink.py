#!/usr/bin/env python3
"""모의 LDAP 콜백 수신 서버 (:1389).

Log4Shell 류 JNDI 인젝션이 성공하면 대상 서버가 이 포트로 LDAP 연결을 시도한다.
실제 LDAP 응답이나 원격 클래스는 절대 돌려주지 않고, 연결 사실만 JSON Lines 로 기록한다(sink).
로그의 LDAP_CALLBACK 건수 = 'JNDI 인젝션이 외부 호출까지 도달한 횟수' (/artex-triage 가 집계).
"""
import datetime
import json
import os
import socketserver

LOG_PATH = os.environ.get("SINK_LOG", "/app/logs/ldap-callbacks.jsonl")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            first = self.request.recv(512)
        except OSError:
            first = b""
        event = {
            "marker": "LDAP_CALLBACK",
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "peer": self.client_address[0],
            "bytes": len(first),
            "head_hex": first[:64].hex(),
        }
        line = json.dumps(event, ensure_ascii=False)
        print(line, flush=True)
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError as e:  # 바인드 마운트 권한 문제여도 stdout(docker compose logs)에는 남는다
            print(f"log write failed: {e}", flush=True)
        # 응답 없이 연결 종료: 원격 코드 로딩까지는 절대 진행시키지 않는다.


if __name__ == "__main__":
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    except OSError:
        pass
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("0.0.0.0", 1389), Handler) as srv:
        print("mock-ldap-sink listening on :1389", flush=True)
        srv.serve_forever()
