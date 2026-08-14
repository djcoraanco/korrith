<?php

require __DIR__ . '/../src/bootstrap.php';

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) ?: '/';

if ($method === 'POST' && $path === '/api/argus/run') {
    $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
    $svc = new App\Services\ArgusService();
    json_response($svc->runArgusInsights($input['orgId'] ?? null, $input['trigger'] ?? null));
    exit;
}

http_response_code(404);
echo 'Not Found';
