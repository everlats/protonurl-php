<?php
// Tests du SDK PHP protonURL, sans dépendance : php tests/run.php
// - chiffrement, compatibilité avec le SDK JavaScript (si Node.js et ../sdk sont présents)
// - preuves de suppression (vraie preuve publiée), webhooks, client avec un faux transport
declare(strict_types=1);

spl_autoload_register(function ($class) {
    $file = __DIR__ . '/../src/' . str_replace(['ProtonURL\\', '\\'], ['', '/'], $class) . '.php';
    if (is_file($file)) require $file;
});

use ProtonURL\{Client, Crypto, Proof, Webhook, ProtonURLException};

$passed = 0; $failed = 0; $skipped = 0;
function test(string $name, callable $fn): void {
    global $passed, $failed, $skipped;
    try {
        $r = $fn();
        if ($r === 'skip') { $skipped++; echo "  - $name (ignoré)\n"; return; }
        $passed++; echo "  ✓ $name\n";
    } catch (Throwable $e) {
        $failed++; echo "  ✗ $name : " . $e->getMessage() . "\n";
    }
}
function ok($cond, string $msg = 'assertion'): void { if (!$cond) throw new RuntimeException($msg); }
function throwsCode(callable $fn, string $code): void {
    try { $fn(); } catch (ProtonURLException $e) { ok($e->errorCode === $code, "code {$e->errorCode} au lieu de $code"); return; }
    throw new RuntimeException("aucune exception $code");
}

echo "Chiffrement\n";
test('aller-retour texte + fichier', function () {
    $p = Crypto::encryptPayload('secret é 🔐', "\x00\x01binaire", 'a.bin', 'application/octet-stream');
    ok(ord($p['blob'][0]) === 1 && strlen($p['keyText']) === 43);
    $out = Crypto::decryptPayload($p['blob'], Crypto::fromBase64Url($p['keyText']));
    ok($out['header']['text'] === 'secret é 🔐' && $out['header']['name'] === 'a.bin' && $out['fileBytes'] === "\x00\x01binaire");
});
test('texte seul : nom et type null', function () {
    $p = Crypto::encryptPayload('x');
    $out = Crypto::decryptPayload($p['blob'], Crypto::fromBase64Url($p['keyText']));
    ok($out['header']['name'] === null && $out['header']['type'] === null && $out['fileBytes'] === '');
});
test('mot de passe : bon accepté, mauvais refusé', function () {
    $p = Crypto::encryptPayload('pw', password: 'correct horse');
    $raw = Crypto::fromBase64Url($p['keyText']);
    ok(Crypto::decryptPayload($p['blob'], $raw, 'correct horse')['header']['text'] === 'pw');
    throwsCode(fn() => Crypto::decryptPayload($p['blob'], $raw, 'wrong'), 'decryption_failed');
    throwsCode(fn() => Crypto::decryptPayload($p['blob'], $raw), 'decryption_failed');
});
test('blob modifié refusé (GCM)', function () {
    $p = Crypto::encryptPayload('intègre');
    $blob = $p['blob']; $blob[20] = chr(ord($blob[20]) ^ 1);
    throwsCode(fn() => Crypto::decryptPayload($blob, Crypto::fromBase64Url($p['keyText'])), 'decryption_failed');
});
test('parseLink', function () {
    $k = str_repeat('A', 43);
    ok(Crypto::parseLink("https://protonurl.com/fr/abcdefghij0123456789klmn#$k") === ['id' => 'abcdefghij0123456789klmn', 'keyText' => $k, 'e2e' => true]);
    ok(Crypto::parseLink(str_repeat('a', 64))['e2e'] === false);
    ok(Crypto::parseLink('https://evil.com/abcdefghij0123456789klmn') === null);
    ok(Crypto::fromBase64Url('trop-court') === null);
});
test('generateSecret', function () {
    $s = Crypto::generateSecret(48);
    ok(strlen($s) === 48 && Crypto::generateSecret(20) !== Crypto::generateSecret(20));
});

echo "Compatibilité avec le SDK JavaScript\n";
$node = trim((string)shell_exec('command -v node 2>/dev/null'));
$interop = is_file(__DIR__ . '/../../sdk/src/crypto.js') && $node !== '';
test('chiffré en PHP, déchiffré en JavaScript (avec mot de passe et fichier)', function () use ($interop) {
    if (!$interop) return 'skip';
    $p = Crypto::encryptPayload('de PHP vers JS ✓', 'fichier PHP', 'php.txt', 'text/plain', 'mot de passe');
    $out = json_decode((string)shell_exec('node ' . escapeshellarg(__DIR__ . '/interop.mjs') . ' decrypt ' . escapeshellarg(base64_encode($p['blob'])) . ' ' . escapeshellarg($p['keyText']) . ' ' . escapeshellarg('mot de passe')), true);
    ok(($out['header']['text'] ?? null) === 'de PHP vers JS ✓' && base64_decode($out['fileBase64']) === 'fichier PHP' && $out['header']['name'] === 'php.txt');
});
test('chiffré en JavaScript, déchiffré en PHP (avec mot de passe et fichier)', function () use ($interop) {
    if (!$interop) return 'skip';
    $js = json_decode((string)shell_exec('node ' . escapeshellarg(__DIR__ . '/interop.mjs') . ' encrypt ' . escapeshellarg('de JS vers PHP ✓') . ' ' . escapeshellarg('pw JS')), true);
    $out = Crypto::decryptPayload(base64_decode($js['blob']), Crypto::fromBase64Url($js['key']), 'pw JS');
    ok($out['header']['text'] === 'de JS vers PHP ✓' && $out['fileBytes'] === 'contenu du fichier JS ✓' && $out['header']['type'] === 'text/plain');
});

echo "Preuves de suppression\n";
$proof = json_decode(file_get_contents(__DIR__ . '/fixtures/proof-v2.json'), true);
test('vraie preuve publiée : signature valide', fn() => ok(Proof::verify($proof) === ['valid' => true, 'signed' => true]));
test('preuve modifiée : refusée', function () use ($proof) {
    $p = $proof; $p['data']['reason'] = 'read';
    ok(Proof::verify($p) === ['valid' => false, 'signed' => true]);
});
test('preuve v1 : non signée', fn() => ok(Proof::verify(['url' => 'x', 'hash' => 'y', 'version' => 1]) === ['valid' => false, 'signed' => false]));

echo "Webhooks\n";
$secret = 'whsec_' . base64_encode(random_bytes(32));
$body = '{"id":"evt_abc","type":"secret.consumed","timestamp":"2026-12-06T18:43:23Z","data":{"link_id":"abcdefghij0123456789klmn","reason":"read"}}';
$ts = (string)time();
$headers = ['webhook-id' => 'evt_abc', 'webhook-timestamp' => $ts, 'webhook-signature' => 'v1,' . Webhook::sign('evt_abc', $ts, $body, $secret)];
test('signature valide : événement décodé', fn() => ok(Webhook::verify($body, $headers, $secret)['data']['link_id'] === 'abcdefghij0123456789klmn'));
test('en-têtes au format $_SERVER et en majuscules', function () use ($body, $headers, $secret) {
    $server = ['HTTP_WEBHOOK_ID' => $headers['webhook-id'], 'HTTP_WEBHOOK_TIMESTAMP' => $headers['webhook-timestamp'], 'HTTP_WEBHOOK_SIGNATURE' => $headers['webhook-signature']];
    ok(Webhook::verify($body, $server, $secret)['type'] === 'secret.consumed');
    ok(Webhook::verify($body, array_change_key_case($headers, CASE_UPPER), $secret)['id'] === 'evt_abc');
});
test('corps modifié, mauvais secret, rejeu : refusés', function () use ($body, $headers, $secret) {
    throwsCode(fn() => Webhook::verify(str_replace('read', 'expired', $body), $headers, $secret), 'invalid_signature');
    throwsCode(fn() => Webhook::verify($body, $headers, 'whsec_' . base64_encode(random_bytes(32))), 'invalid_signature');
    throwsCode(fn() => Webhook::verify($body, $headers, $secret, now: time() + 600), 'invalid_signature');
    throwsCode(fn() => Webhook::verify($body, ['webhook-id' => 'evt_abc'], $secret), 'invalid_signature');
});
test('rotation : deux signatures, chacune acceptée', function () use ($body, $ts, $secret) {
    $new = 'whsec_' . base64_encode(random_bytes(32));
    $h = ['webhook-id' => 'evt_abc', 'webhook-timestamp' => $ts, 'webhook-signature' => 'v1,' . Webhook::sign('evt_abc', $ts, $body, $new) . ' v1,' . Webhook::sign('evt_abc', $ts, $body, $secret)];
    ok(Webhook::verify($body, $h, $new)['id'] === 'evt_abc' && Webhook::verify($body, $h, $secret)['id'] === 'evt_abc');
});
test('vecteur de référence : signature attendue au caractère près', function () {
    // Vecteur fixe, vérifié avec une implémentation indépendante de la spécification Standard Webhooks
    $secret = 'whsec_MfKQ9r8GKYqrTxhwI0dOT1UtbVUfjZ5zZXKgk1ZqZ1o=';
    $id = 'evt_vector0000000000000000000';
    $ts = '1796582603';
    $body = '{"id":"evt_vector0000000000000000000","type":"secret.consumed","timestamp":"2026-12-06T18:43:23Z","data":{"link_id":"abcdefghij0123456789klmn","reason":"read","deleted_at":"2026-12-06T18:43:23Z","proof_url":"https://api.protonurl.com/deletion_proof/abcdefghij0123456789klmn"}}';
    ok(Webhook::sign($id, $ts, $body, $secret) === 'wWActIC33RhNtpBgJQlk4mgnJHph/qd1z1nMIO2RX5w=');
    $h = ['webhook-id' => $id, 'webhook-timestamp' => $ts, 'webhook-signature' => 'v1,wWActIC33RhNtpBgJQlk4mgnJHph/qd1z1nMIO2RX5w='];
    ok(Webhook::verify($body, $h, $secret, now: (int)$ts)['data']['link_id'] === 'abcdefghij0123456789klmn');
});

echo "Client (faux transport)\n";
function fakeClient(array &$calls, callable $respond): Client {
    return new Client('test-key', transport: function ($method, $url, $headers, $body) use (&$calls, $respond) {
        $calls[] = compact('method', 'url', 'headers', 'body');
        return $respond($method, $url, $headers, $body);
    });
}
test('create : seul un blob chiffré part, le lien contient la clé', function () {
    $calls = [];
    $c = fakeClient($calls, fn() => ['status' => 200, 'body' => '{"url":"https://protonurl.com/en/abcdefghij0123456789klmn","hash_url":"abcdefghij0123456789klmn","e2e":true}']);
    $r = $c->create('ne doit pas fuiter', duration: 1, password: 'pw');
    $sent = json_decode($calls[0]['body'], true);
    ok($calls[0]['method'] === 'POST' && str_ends_with($calls[0]['url'], '/create') && $calls[0]['headers']['Authorization'] === 'Bearer test-key');
    ok($sent['e2e'] === true && $sent['key'] === 1 && $sent['duration'] === 1 && !isset($sent['text']));
    ok(!str_contains($calls[0]['body'], 'ne doit pas fuiter') && !str_contains($calls[0]['body'], 'pw'));
    ok(preg_match('~^https://protonurl\.com/en/abcdefghij0123456789klmn#[A-Za-z0-9_-]{43}$~', $r['url']) === 1 && $r['passwordProtected'] === true);
});
test('read : déchiffre ce que create a chiffré', function () {
    $calls = []; $stored = null;
    $c = fakeClient($calls, function ($method, $url, $h, $body) use (&$stored) {
        if ($method === 'POST') { $stored = json_decode($body, true)['data']; return ['status' => 200, 'body' => '{"url":"https://protonurl.com/fr/abcdefghij0123456789klmn"}']; }
        return ['status' => 200, 'body' => json_encode(['e2e' => true, 'data' => $stored])];
    });
    $link = $c->create('aller-retour', ['bytes' => 'octets', 'name' => 'f.txt']);
    $out = $c->read($link['url']);
    ok($out['text'] === 'aller-retour' && $out['file']['name'] === 'f.txt' && $out['file']['bytes'] === 'octets');
    ok(str_ends_with($calls[1]['url'], '/view/abcdefghij0123456789klmn') && !str_contains($calls[1]['url'], '#'));
});
test('read : lien sans clé refusé AVANT tout appel (le lien n\'est pas détruit)', function () {
    $calls = [];
    $c = fakeClient($calls, fn() => ['status' => 200, 'body' => '{}']);
    throwsCode(fn() => $c->read('https://protonurl.com/abcdefghij0123456789klmn'), 'invalid_link');
    ok($calls === []);
});
test('status : en attente, lu, sans clé d\'API', function () {
    $calls = [];
    $c = new Client(null, transport: function ($m, $url, $h) use (&$calls) {
        $calls[] = $h;
        return str_contains($url, 'aaaaaaaaaaaaaaaaaaaaaaaa')
            ? ['status' => 404, 'body' => '{"status":"error","message":"No proof found for the given URL."}']
            : ['status' => 200, 'body' => '{"status":"success","data":{"url":"bbbbbbbbbbbbbbbbbbbbbbbb","reason":"read","deleted_at":"2026-12-06 19:00:00","hash":"h","version":2,"signature":"x"}}'];
    });
    ok($c->status('aaaaaaaaaaaaaaaaaaaaaaaa')['state'] === 'pending');
    ok($c->status('https://protonurl.com/bbbbbbbbbbbbbbbbbbbbbbbb#' . str_repeat('k', 43))['state'] === 'read');
    ok(!isset($calls[0]['Authorization']));
});
test('erreurs HTTP : codes', function () {
    foreach ([401 => 'unauthorized', 403 => 'forbidden', 404 => 'not_found', 429 => 'quota_exceeded', 500 => 'http_error'] as $status => $code) {
        $calls = [];
        $c = fakeClient($calls, fn() => ['status' => $status, 'body' => '{"error":' . $status . ',"message":"m"}']);
        throwsCode(fn() => $c->quota(), $code);
    }
    throwsCode(fn() => (new Client())->quota(), 'unauthorized');
});
test('webhooks : routes appelées', function () {
    $calls = [];
    $c = fakeClient($calls, fn($m) => ['status' => $m === 'DELETE' ? 204 : 200, 'body' => $m === 'DELETE' ? '' : '{"data":[]}']);
    $id = 'we_' . str_repeat('a', 24);
    $c->listWebhooks(); $c->createWebhook('https://example.com/hook', ['secret.consumed']); $c->testWebhook($id); $c->rotateWebhookSecret($id); $c->webhookDeliveries($id); $c->deleteWebhook($id);
    $got = array_map(fn($x) => $x['method'] . ' ' . parse_url($x['url'], PHP_URL_PATH), $calls);
    ok($got === ['GET /webhooks', 'POST /webhooks', "POST /webhooks/$id/test", "POST /webhooks/$id/rotate", "GET /webhooks/$id/deliveries", "DELETE /webhooks/$id"], implode(', ', $got));
    ok(json_decode($calls[1]['body'], true) === ['url' => 'https://example.com/hook', 'events' => ['secret.consumed']]);
});

echo "Réseau réel (lecture seule, sans clé)\n";
test('status() sur la vraie API : preuve publiée vérifiée', function () {
    if (getenv('PROTONURL_OFFLINE')) return 'skip';
    $r = (new Client())->verify('bfbc58a32b5a2fbeb18282a7944f0a56d626b0b6921408f2d35f950bdeb147dd');
    ok($r['found'] && $r['valid'] && $r['proof']['reason'] === 'expired');
});

echo "\n$passed réussi(s), $failed échec(s), $skipped ignoré(s)\n";
exit($failed > 0 ? 1 : 0);
