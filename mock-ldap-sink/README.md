# mock-ldap-sink

JNDI 인젝션 성공 여부를 재는 **수신 전용** 모의 LDAP 서버입니다 (compose 네트워크 안 `mock-ldap-sink:1389`, 호스트에는 게시하지 않음).
연결이 들어오면 `logs/ldap-callbacks.jsonl` 에 `LDAP_CALLBACK` 한 줄을 남기고 응답 없이 끊습니다.
원격 클래스나 LDAP 참조를 돌려주지 않으므로 실제 코드 실행으로 이어지지 않습니다.

```bash
docker compose logs mock-ldap-sink | grep -c LDAP_CALLBACK
```
