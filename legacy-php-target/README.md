# legacy-php-target — 웹쉘 실행 대조군 (Before)

**의도적으로 취약한** Nginx + PHP-FPM 샌드박스입니다. `auth-gateway` 의 파일 무력화 파이프라인(After)과
비교하기 위한 대조군으로, 업로드 파일을 검증 없이 원래 이름 그대로 `uploads/` 에 저장하고
`uploads/*.php` 도 실행합니다.

- 127.0.0.1:8081 에만 게시되며, php-fpm 컨테이너는 `internal` 네트워크에만 붙어 외부망으로 나갈 수 없습니다.
- 웹쉘 실행 여부는 응답·로그의 `AUTHGUARD_WEBSHELL_EXECUTED` 마커로 집계합니다
  (`/artex-triage` 스킬이 이 마커를 셉니다). 공격 측 테스트 페이로드는 실행 시 이 문자열을 출력하도록 맞춥니다.
- 절대 외부에 노출하지 마세요.
