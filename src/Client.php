<?php

declare(strict_types=1);

namespace ProtonURL;

/**
 * Client protonURL : crée, lit et suit des liens à usage unique chiffrés de bout en bout.
 * Le chiffrement et le déchiffrement se font ici ; l'API ne reçoit qu'un blob chiffré.
 * Documentation de l'API : https://protonurl.com/api-docs.html
 *
 *   $client = new \ProtonURL\Client(getenv('PROTONURL_API_KEY'));
 *   $link = $client->create(text: 'db-password', duration: 72);
 *   echo $link['url'];
 */
class Client
{
    public const VERSION = '0.1.0';
    public const DURATIONS = [1, 72, 168, 744, 4464, 8760];
    public const DEFAULT_API_URL = 'https://api.protonurl.com';
    public const WEBHOOK_EVENTS = ['secret.consumed', 'secret.expired'];

    private string $baseUrl;
    private string $userAgent;
    /** @var callable(string, string, array<string, string>, ?string): array{status: int, body: string} */
    private $transport;

    /**
     * @param string|null $apiKey    clé d'API (obligatoire pour create, read, quota et webhooks)
     * @param string      $baseUrl   https://api.protonurl.com par défaut
     * @param callable|null $transport fonction (méthode, url, en-têtes, corps) → ['status' => int, 'body' => string],
     *                                 pour remplacer curl (tests, client HTTP de votre framework)
     */
    public function __construct(
        private ?string $apiKey = null,
        string $baseUrl = self::DEFAULT_API_URL,
        ?string $userAgent = null,
        ?callable $transport = null,
        private int $timeout = 30,
    ) {
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->userAgent = $userAgent ?? 'protonurl-php/' . self::VERSION;
        $this->transport = $transport ?? [$this, 'curlTransport'];
    }

    // ── Liens ────────────────────────────────────────────────────────────────

    /**
     * Crée un lien à usage unique, chiffré de bout en bout.
     *
     * @param string $text      texte secret
     * @param array{bytes: string, name?: string, type?: string}|null $file fichier à joindre
     * @param int    $duration  durée de vie en heures si le lien n'est jamais ouvert (1, 72, 168, 744, 4464, 8760)
     * @param string $password  mot de passe supplémentaire, à transmettre par un autre canal
     * @return array{url: string, id: string, expiresInHours: int, passwordProtected: bool}
     *         url : lien complet, clé comprise, à donner au destinataire
     */
    public function create(string $text = '', ?array $file = null, int $duration = 72, string $password = ''): array
    {
        if (!in_array($duration, self::DURATIONS, true)) {
            throw new \InvalidArgumentException('duration must be one of ' . implode(', ', self::DURATIONS) . ' (hours)');
        }
        if ($text === '' && $file === null) {
            throw new \InvalidArgumentException('Give a text, a file, or both.');
        }
        if ($file !== null && !isset($file['bytes'])) {
            throw new \InvalidArgumentException('file must be an array with "bytes" (and optionally "name" and "type").');
        }
        $payload = Crypto::encryptPayload(
            $text,
            $file['bytes'] ?? null,
            $file !== null ? ($file['name'] ?? 'file') : null,
            $file['type'] ?? null,
            $password,
        );
        $res = $this->request('POST', '/create', [
            'e2e'      => true,
            'data'     => base64_encode($payload['blob']),
            'duration' => $duration,
            'key'      => $password !== '' ? 1 : 0,
        ]);
        $link = Crypto::parseLink((string)($res['url'] ?? ''));
        return [
            'url'               => $res['url'] . '#' . $payload['keyText'],
            'id'                => $link['id'] ?? (string)($res['hash_url'] ?? ''),
            'expiresInHours'    => $duration,
            'passwordProtected' => $password !== '',
        ];
    }

    /** Crée un lien pour un fichier local (lu ici, chiffré ici, jamais envoyé en clair). */
    public function createFromFile(string $path, string $text = '', int $duration = 72, string $password = '', ?string $type = null): array
    {
        $bytes = @file_get_contents($path);
        if ($bytes === false) {
            throw new \InvalidArgumentException("Cannot read file: $path");
        }
        return $this->create($text, ['bytes' => $bytes, 'name' => basename($path), 'type' => $type ?? (mime_content_type($path) ?: null)], $duration, $password);
    }

    /**
     * Ouvre un lien et renvoie son contenu. ATTENTION : l'ouverture DÉTRUIT le lien.
     * Un mauvais mot de passe le détruit aussi : demandez-le avant.
     *
     * @param string $link lien complet, avec la partie après « # »
     * @return array{text: string, file: array{name: ?string, type: ?string, bytes: string}|null}
     */
    public function read(string $link, string $password = ''): array
    {
        $parsed = Crypto::parseLink($link);
        if ($parsed === null) {
            throw new ProtonURLException('invalid_link', 'This is not a protonURL link.');
        }
        // Vérifié avant l'appel : ouvrir le lien le détruit
        $raw = $parsed['e2e'] ? Crypto::fromBase64Url($parsed['keyText'] ?? '') : null;
        if ($parsed['e2e'] && $raw === null) {
            throw new ProtonURLException('invalid_link', 'The link is incomplete: the key after "#" is missing or damaged.');
        }

        $headers = !$parsed['e2e'] && $password !== '' ? ['X-Secret-Key' => $password] : [];
        $res = $this->request('GET', '/view/' . $parsed['id'], null, $headers);

        if (!empty($res['e2e'])) {
            try {
                $out = Crypto::decryptPayload(base64_decode((string)$res['data']), $raw, $password);
            } catch (ProtonURLException) {
                throw new ProtonURLException('decryption_failed', 'The link was opened (and is now destroyed) but could not be decrypted: wrong password or damaged key.');
            }
            $hasFile = !empty($out['header']['name']) || $out['fileBytes'] !== '';
            return [
                'text' => (string)($out['header']['text'] ?? ''),
                'file' => $hasFile ? ['name' => $out['header']['name'] ?? null, 'type' => $out['header']['type'] ?? null, 'bytes' => $out['fileBytes']] : null,
            ];
        }
        // Lien chiffré côté serveur
        return [
            'text' => (string)($res['text'] ?? ''),
            'file' => !empty($res['file']) ? [
                'name'  => $res['file']['name'] ?? null,
                'type'  => $res['file']['mime_type'] ?? null,
                'bytes' => base64_decode((string)($res['file']['data'] ?? '')),
            ] : null,
        ];
    }

    /**
     * État d'un lien, d'après sa preuve de suppression publique. N'ouvre pas le lien, n'utilise
     * pas de quota, ne nécessite pas de clé. La partie après « # » n'est jamais envoyée.
     *
     * @return array{state: string, deletedAt: ?string, proof: ?array} state : pending, read ou expired
     */
    public function status(string $link): array
    {
        $parsed = Crypto::parseLink($link);
        if ($parsed === null) {
            throw new ProtonURLException('invalid_link', 'This is not a protonURL link.');
        }
        try {
            $res = $this->request('GET', '/deletion_proof/' . $parsed['id'], null, [], false);
        } catch (ProtonURLException $e) {
            if ($e->errorCode === 'not_found') {
                return ['state' => 'pending', 'deletedAt' => null, 'proof' => null];
            }
            throw $e;
        }
        if (($res['status'] ?? null) !== 'success' || !is_array($res['data'] ?? null)) {
            return ['state' => 'pending', 'deletedAt' => null, 'proof' => null];
        }
        return ['state' => (string)$res['data']['reason'], 'deletedAt' => $res['data']['deleted_at'] ?? null, 'proof' => $res['data']];
    }

    /**
     * Récupère et vérifie la preuve de suppression d'un lien (signature ECDSA P-256).
     *
     * @return array{found: bool, valid: bool, signed: bool, proof: ?array}
     */
    public function verify(string $link): array
    {
        $proof = $this->status($link)['proof'];
        if ($proof === null) {
            return ['found' => false, 'valid' => false, 'signed' => false, 'proof' => null];
        }
        return ['found' => true] + Proof::verify($proof) + ['proof' => $proof];
    }

    /** Offre et appels restants de la clé (gratuit). */
    public function quota(): array
    {
        return $this->request('GET', '/quota');
    }

    // ── Webhooks (offres Pro et Business ; ne consomment pas de quota) ──────

    /** @return list<array{id: string, url: string, events: list<string>, created_at: string}> */
    public function listWebhooks(): array
    {
        return $this->request('GET', '/webhooks')['data'] ?? [];
    }

    /**
     * Enregistre une adresse HTTPS. Le secret « whsec_… » n'est renvoyé qu'ici : conservez-le.
     *
     * @param list<string> $events secret.consumed et/ou secret.expired (les deux par défaut)
     * @return array{id: string, url: string, events: list<string>, created_at: string, secret: string}
     */
    public function createWebhook(string $url, array $events = self::WEBHOOK_EVENTS): array
    {
        return $this->request('POST', '/webhooks', ['url' => $url, 'events' => array_values($events)]);
    }

    public function getWebhook(string $id): array
    {
        return $this->request('GET', '/webhooks/' . self::webhookId($id));
    }

    public function deleteWebhook(string $id): void
    {
        $this->request('DELETE', '/webhooks/' . self::webhookId($id));
    }

    /** Nouveau secret ; l'ancien reste accepté 24 h (deuxième signature). */
    public function rotateWebhookSecret(string $id): array
    {
        return $this->request('POST', '/webhooks/' . self::webhookId($id) . '/rotate');
    }

    /** Envoie un événement webhook.test et renvoie le résultat de l'essai. */
    public function testWebhook(string $id): array
    {
        return $this->request('POST', '/webhooks/' . self::webhookId($id) . '/test');
    }

    /** 20 dernières livraisons de l'adresse. */
    public function webhookDeliveries(string $id): array
    {
        return $this->request('GET', '/webhooks/' . self::webhookId($id) . '/deliveries')['data'] ?? [];
    }

    private static function webhookId(string $id): string
    {
        if (!preg_match('/^we_[a-z0-9]{24}$/', $id)) {
            throw new \InvalidArgumentException('Invalid webhook endpoint id (expected "we_" followed by 24 characters).');
        }
        return $id;
    }

    // ── HTTP ─────────────────────────────────────────────────────────────────

    private function request(string $method, string $path, ?array $body = null, array $headers = [], bool $auth = true): array
    {
        if ($auth && !$this->apiKey) {
            throw new ProtonURLException('unauthorized', 'An API key is required. Get a free key at https://protonurl.com/free-trial.html');
        }
        $h = ['Accept' => 'application/json', 'User-Agent' => $this->userAgent] + $headers;
        if ($auth) {
            $h['Authorization'] = 'Bearer ' . $this->apiKey;
        }
        $payload = null;
        if ($body !== null) {
            $h['Content-Type'] = 'application/json';
            $payload = json_encode($body, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        }

        $res = ($this->transport)($method, $this->baseUrl . $path, $h, $payload);
        $status = (int)$res['status'];
        $data = $res['body'] !== '' ? json_decode($res['body'], true) : null;
        if ($status < 200 || $status >= 300) {
            $code = match (true) {
                $status === 401 => 'unauthorized',
                $status === 403 => 'forbidden',
                $status === 404 => 'not_found',
                $status === 429 => 'quota_exceeded',
                default         => 'http_error',
            };
            throw new ProtonURLException($code, is_array($data) && isset($data['message']) ? (string)$data['message'] : "HTTP $status", $status);
        }
        return is_array($data) ? $data : [];
    }

    /** @return array{status: int, body: string} */
    private function curlTransport(string $method, string $url, array $headers, ?string $body): array
    {
        $ch = curl_init($url);
        $lines = [];
        foreach ($headers as $name => $value) {
            $lines[] = $name . ': ' . $value;
        }
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_HTTPHEADER     => $lines,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS      => CURLPROTO_HTTPS | CURLPROTO_HTTP,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_TIMEOUT        => $this->timeout,
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $response = curl_exec($ch);
        if ($response === false) {
            $error = curl_error($ch);
            curl_close($ch);
            throw new ProtonURLException('network_error', 'Network error: ' . $error);
        }
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return ['status' => $status, 'body' => (string)$response];
    }
}
