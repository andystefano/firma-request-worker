<?php
declare(strict_types=1);

header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-store');

function loadEnv(string $path): array
{
    $values = [];
    if (!is_readable($path)) {
        return $values;
    }

    $lines = file($path, FILE_IGNORE_NEW_LINES);
    if ($lines === false) {
        return $values;
    }

    foreach ($lines as $line) {
        $line = trim($line);
        if ($line === '' || str_starts_with($line, '#')) {
            continue;
        }
        $parts = explode('=', $line, 2);
        if (count($parts) !== 2) {
            continue;
        }
        $values[trim($parts[0])] = trim($parts[1], " \t\"'");
    }

    return $values;
}

function headerValue(array $headers, string $wanted): ?string
{
    foreach ($headers as $name => $value) {
        if (strcasecmp((string) $name, $wanted) === 0) {
            return is_array($value) ? implode(', ', $value) : (string) $value;
        }
    }

    return null;
}

function h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function verifyEdgeRequest(
    array $env,
    string $method,
    string $path,
    string $query,
    string $rawBody,
    ?string $kid,
    ?string $ip,
    ?string $ts,
    ?string $sig,
    ?string $connectingIp
): array {
    $expectedKid = $env['EDGE_KID'] ?? 'k1';
    $publicKeyB64 = $env['PUBLIC_KEY_K1'] ?? '';
    $maxSkew = (int) ($env['EDGE_MAX_SKEW_SECONDS'] ?? '120');

    if ($publicKeyB64 === '') {
        return [false, 'Falta PUBLIC_KEY_K1 en .env', ''];
    }
    if (!extension_loaded('sodium')) {
        return [false, 'PHP no tiene la extensión sodium', ''];
    }
    if ($kid === null || $ip === null || $ts === null || $sig === null) {
        return [false, 'Faltan headers X-Edge-*', ''];
    }
    if ($kid !== $expectedKid) {
        return [false, 'X-Edge-Kid no coincide', ''];
    }
    if ($connectingIp === null || $connectingIp === '' || $ip !== $connectingIp) {
        return [false, 'X-Edge-IP no coincide con CF-Connecting-IP', ''];
    }
    if (!preg_match('/^\d+$/', $ts)) {
        return [false, 'X-Edge-Ts no es un timestamp unix', ''];
    }

    $skew = abs(time() - (int) $ts);
    if ($skew > $maxSkew) {
        return [false, 'X-Edge-Ts fuera de la ventana de ' . $maxSkew . ' segundos', ''];
    }

    $publicKey = base64_decode($publicKeyB64, true);
    $signature = base64_decode($sig, true);
    if ($publicKey === false || strlen($publicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
        return [false, 'PUBLIC_KEY_K1 no es una clave Ed25519 raw de 32 bytes', ''];
    }
    if ($signature === false || strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES) {
        return [false, 'X-Edge-Sig no es una firma Ed25519 de 64 bytes', ''];
    }

    $bodyForHash = ($method === 'GET' || $method === 'HEAD') ? '' : $rawBody;
    $bodyHash = hash('sha256', $bodyForHash);
    $canonical = implode("\n", [
        'v1',
        $kid,
        strtoupper($method),
        $path,
        $query,
        $ip,
        $ts,
        $bodyHash,
    ]);

    try {
        $ok = sodium_crypto_sign_verify_detached($signature, $canonical, $publicKey);
    } catch (SodiumException $e) {
        return [false, 'No se pudo verificar la firma', $canonical];
    }

    if (!$ok) {
        return [false, 'La firma no coincide con el string canónico', $canonical];
    }

    return [true, 'Firma válida', $canonical];
}

$env = loadEnv(__DIR__ . DIRECTORY_SEPARATOR . '.env');

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? '');
$uri = $_SERVER['REQUEST_URI'] ?? '';
$scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
$host = $_SERVER['HTTP_HOST'] ?? '';
$rawBody = file_get_contents('php://input');
if ($rawBody === false) {
    $rawBody = '';
}

$path = parse_url($uri, PHP_URL_PATH);
$path = is_string($path) ? $path : '';
$queryRaw = parse_url($uri, PHP_URL_QUERY);
$query = (is_string($queryRaw) && $queryRaw !== '') ? '?' . $queryRaw : '';

$bodyForDisplay = ($method === 'GET' || $method === 'HEAD') ? '' : $rawBody;
$bodyHash = hash('sha256', $bodyForDisplay);

$headers = function_exists('getallheaders') ? getallheaders() : [];
if ($headers === false || $headers === []) {
    $headers = [];
    foreach ($_SERVER as $key => $value) {
        if (str_starts_with($key, 'HTTP_')) {
            $name = str_replace(' ', '-', ucwords(strtolower(str_replace('_', ' ', substr($key, 5)))));
            $headers[$name] = $value;
        }
    }
}

ksort($headers, SORT_NATURAL | SORT_FLAG_CASE);

$edge = [
    'X-Edge-Kid' => headerValue($headers, 'X-Edge-Kid'),
    'X-Edge-IP' => headerValue($headers, 'X-Edge-IP'),
    'X-Edge-Ts' => headerValue($headers, 'X-Edge-Ts'),
    'X-Edge-Sig' => headerValue($headers, 'X-Edge-Sig'),
];

[$legit, $reason, $canonical] = verifyEdgeRequest(
    $env,
    $method,
    $path,
    $query,
    $rawBody,
    $edge['X-Edge-Kid'],
    $edge['X-Edge-IP'],
    $edge['X-Edge-Ts'],
    $edge['X-Edge-Sig'],
    headerValue($headers, 'CF-Connecting-IP')
);

?>
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Request recibido</title>
<style>
body { font-family: ui-monospace, Consolas, monospace; margin: 1.5rem; }
h1, h2 { font-family: system-ui, sans-serif; }
.ok { color: #0a7a28; }
.bad { color: #b00020; }
table { border-collapse: collapse; width: 100%; }
td, th { border: 1px solid #ccc; padding: 0.35rem 0.6rem; vertical-align: top; text-align: left; }
th { width: 16rem; background: #f6f6f6; }
pre { white-space: pre-wrap; word-break: break-all; background: #f6f6f6; padding: 0.8rem; }
</style>
</head>
<body>
<h1>Request recibido</h1>

<h2 class="<?= $legit ? 'ok' : 'bad' ?>"><?= $legit ? 'LEGÍTIMO' : 'NO LEGÍTIMO' ?></h2>
<p><?= h($reason) ?></p>

<h2>Firma del edge</h2>
<table>
<?php foreach ($edge as $name => $value): ?>
<tr><th><?= h($name) ?></th><td><?= $value === null ? '<em>ausente</em>' : h($value) ?></td></tr>
<?php endforeach; ?>
<tr><th>SHA-256 del body</th><td><?= h($bodyHash) ?></td></tr>
<tr><th>Bytes del body</th><td><?= strlen($bodyForDisplay) ?></td></tr>
</table>

<h2>String canónico</h2>
<pre><?= $canonical === '' ? '(no se armó)' : h($canonical) ?></pre>

<h2>Request</h2>
<table>
<tr><th>Método</th><td><?= h($method) ?></td></tr>
<tr><th>URL</th><td><?= h($scheme . '://' . $host . $uri) ?></td></tr>
<tr><th>Path</th><td><?= h($path) ?></td></tr>
<tr><th>Query</th><td><?= h($query) ?></td></tr>
</table>

<h2>Headers</h2>
<table>
<?php foreach ($headers as $name => $value): ?>
<tr><th><?= h((string) $name) ?></th><td><?= h(is_array($value) ? implode(', ', $value) : (string) $value) ?></td></tr>
<?php endforeach; ?>
</table>

<h2>Body</h2>
<pre><?= $bodyForDisplay === '' ? '(vacío)' : h($bodyForDisplay) ?></pre>
</body>
</html>
