# protonurl/protonurl

PHP SDK for [protonURL](https://protonurl.com): share passwords, API keys and files through **one-time, end-to-end encrypted links**, check whether they were opened, verify deletion proofs, and receive **signed webhooks**.

- Content is encrypted **in your PHP process** (AES-256-GCM). protonURL only receives encrypted data; the key stays after the `#` of the link and is never sent.
- A link opens **once**, then the content is deleted. If never opened, it expires (1 hour to 1 year).
- Each deletion produces a **signed proof** (ECDSA P-256) that you can verify.
- Links are compatible with [protonurl.com](https://protonurl.com) and with the [JavaScript SDK and CLI](https://www.npmjs.com/package/protonurl).
- PHP 8.1+, extensions `openssl`, `curl` and `json`. No other dependency.

Creating and opening links needs an API key: [free key, 20 calls/month](https://protonurl.com/en/free-trial.html). Checking a link's status and verifying proofs need no key and use no quota. Webhooks are available on the Pro and Business plans.

```sh
composer require protonurl/protonurl
```

## Create and read links

```php
use ProtonURL\Client;

$protonurl = new Client(getenv('PROTONURL_API_KEY'));

// Create: text, file, or both. Duration in hours: 1, 72 (default), 168, 744, 4464, 8760
$link = $protonurl->create(text: 'db password: hunter2', duration: 72);
echo $link['url'];   // full link, key included: give it to the recipient

$protonurl->createFromFile('/path/to/contract.pdf', duration: 168, password: 'sent-separately');
$protonurl->create(text: 'see attachment', file: ['bytes' => $pdf, 'name' => 'contract.pdf', 'type' => 'application/pdf']);

// Read: THIS DESTROYS THE LINK. A wrong password destroys it too: ask for it first.
$secret = $protonurl->read($url);              // ['text' => …, 'file' => ['name', 'type', 'bytes'] | null]
$secret = $protonurl->read($url, password: 'sent-separately');
```

## Status and deletion proofs (no key, free)

```php
$protonurl = new Client();                     // no API key needed

$status = $protonurl->status($url);            // ['state' => 'pending'|'read'|'expired', 'deletedAt' => …, 'proof' => …]
$check  = $protonurl->verify($url);            // ['found' => true, 'valid' => true, 'signed' => true, 'proof' => …]

\ProtonURL\Proof::verify($proofArray);         // offline, with the published public key
```

## Webhooks (Pro and Business)

Get notified when a link you created is opened (`secret.consumed`) or expires unopened (`secret.expired`). Events never contain the content, the key, the password or an IP address.

```php
$endpoint = $protonurl->createWebhook('https://example.com/protonurl-webhook');
// Store $endpoint['secret'] (whsec_…) securely: it is shown only once.

$protonurl->testWebhook($endpoint['id']);          // sends a signed webhook.test event
$protonurl->webhookDeliveries($endpoint['id']);    // last 20 deliveries
$protonurl->rotateWebhookSecret($endpoint['id']);  // new secret; the old one stays valid 24 h
$protonurl->listWebhooks();
$protonurl->deleteWebhook($endpoint['id']);
```

Receiving endpoint:

```php
use ProtonURL\{Webhook, ProtonURLException};

try {
    $event = Webhook::verify(file_get_contents('php://input'), getallheaders(), getenv('PROTONURL_WEBHOOK_SECRET'));
} catch (ProtonURLException $e) {
    http_response_code(400);
    exit;
}

// Delivery is at least once: deduplicate with $event['id'] (same for every retry)
if ($event['type'] === 'secret.consumed') {
    // $event['data']['link_id'], $event['data']['deleted_at'], $event['data']['proof_url']
}
http_response_code(204);
```

`Webhook::verify()` checks the signature ([Standard Webhooks](https://www.standardwebhooks.com) format, HMAC-SHA256) on the **raw body**, accepts the two signatures sent during a secret rotation, and rejects timestamps more than 5 minutes away from your clock. Headers can come from `getallheaders()`, `$_SERVER` or a PSR-7 request (`$request->getHeaders()`).

## Errors

Every API error throws `ProtonURL\ProtonURLException` with `$e->errorCode`: `unauthorized`, `forbidden`, `not_found`, `quota_exceeded`, `invalid_link`, `decryption_failed`, `invalid_signature`, `http_error`, `network_error`, and `$e->status` (HTTP status, if any).

## Low-level functions

`ProtonURL\Crypto` exposes `encryptPayload()`, `decryptPayload()`, `parseLink()` and `generateSecret()` (unbiased random secrets). The payload format is documented in the [API reference](https://protonurl.com/api-docs.html).

Your own HTTP client can replace curl: `new Client($key, transport: fn ($method, $url, $headers, $body) => ['status' => …, 'body' => …])`.

## Tests

```sh
composer test      # or: php tests/run.php
```

The tests cover encryption, interoperability with the JavaScript SDK (when Node.js is available), proof verification against a real published proof, webhook signatures, and the client with a fake transport.

## Links

- [API documentation](https://protonurl.com/api-docs.html) · [OpenAPI contract](https://protonurl.com/openapi.json)
- [How protonURL encrypts your secrets](https://protonurl.com/en/cryptography.html)
- [All integrations](https://protonurl.com/en/integrations.html)

MIT License.
