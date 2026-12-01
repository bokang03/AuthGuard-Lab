<?php
// [의도적 취약점] 확장자·MIME·내용 검증 없이 원래 파일명 그대로 웹 루트 아래에 저장한다.
// auth-gateway 의 4단계 파일 무력화 파이프라인과 비교하기 위한 Before 대조군. 외부 노출 금지.
header('Content-Type: application/json; charset=utf-8');
if (!isset($_FILES['file'])) { http_response_code(400); echo json_encode(['error' => 'no file']); exit; }
$name = basename($_FILES['file']['name']);
$dest = __DIR__ . '/uploads/' . $name;
if (!move_uploaded_file($_FILES['file']['tmp_name'], $dest)) { http_response_code(500); echo json_encode(['error' => 'save failed']); exit; }
error_log("[legacy-upload] stored $name");
echo json_encode(['stored' => "/uploads/$name"]);
