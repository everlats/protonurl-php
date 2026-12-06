<?php

declare(strict_types=1);

namespace ProtonURL;

/**
 * Vérification des webhooks protonURL (format Standard Webhooks, https://www.standardwebhooks.com).
 *
 *   $event = \ProtonURL\Webhook::verify(file_get_contents('php://input'), getallheaders(), $secret);
 *   if ($event['type'] === 'secret.consumed') { ... $event['data']['link_id'] ... }
 *
 * Signature : « v1, » + base64(HMAC-SHA256(clé, « id.timestamp.corps »)), clé = base64 du secret
 * après « whsec_ ». Plusieurs signatures séparées par des espaces pendant une rotation du secret.
 */
final class Webhook
{
    public const TOLERANCE = 300;

    /**
     * Vérifie la signature et l'horodatage, puis renvoie l'événement décodé.
     *
     * @param string   $rawBody   corps brut de la requête (php://input), AVANT tout décodage
     * @param array    $headers   en-têtes (getallheaders(), PSR-7 getHeaders() ou $_SERVER)
     * @param string   $secret    secret « whsec_… » reçu à la création ou à la rotation
     * @param int      $tolerance écart maximal accepté avec l'horloge, en secondes (rejeu)
     * @return array{id: string, type: string, timestamp: string, data: array}
     * @throws ProtonURLException invalid_signature
     */
    public static function verify(string $rawBody, array $headers, string $secret, int $tolerance = self::TOLERANCE, ?int $now = null): array
    {
        $id = self::header($headers, 'webhook-id');
        $timestamp = self::header($headers, 'webhook-timestamp');
        $signatures = self::header($headers, 'webhook-signature');
        if ($id === null || $timestamp === null || $signatures === null || !ctype_digit($timestamp)) {
            throw new ProtonURLException('invalid_signature', 'Missing webhook-id, webhook-timestamp or webhook-signature header.');
        }
        if (abs(($now ?? time()) - (int)$timestamp) > $tolerance) {
            throw new ProtonURLException('invalid_signature', 'Webhook timestamp outside the tolerance window (possible replay).');
        }

        $expected = self::sign($id, $timestamp, $rawBody, $secret);
        foreach (explode(' ', $signatures) as $part) {
            [$version, $signature] = array_pad(explode(',', $part, 2), 2, '');
            if ($version === 'v1' && hash_equals($expected, $signature)) {
                $event = json_decode($rawBody, true);
                if (!is_array($event)) {
                    throw new ProtonURLException('invalid_signature', 'Webhook body is not valid JSON.');
                }
                return $event;
            }
        }
        throw new ProtonURLException('invalid_signature', 'Invalid webhook signature.');
    }

    /** Signature v1 (sans le préfixe « v1, ») : utile pour tester votre propre point de réception. */
    public static function sign(string $id, string $timestamp, string $rawBody, string $secret): string
    {
        $key = base64_decode(str_starts_with($secret, 'whsec_') ? substr($secret, 6) : $secret, true);
        if ($key === false || $key === '') {
            throw new \InvalidArgumentException('Invalid webhook secret: expected "whsec_" followed by base64.');
        }
        return base64_encode(hash_hmac('sha256', $id . '.' . $timestamp . '.' . $rawBody, $key, true));
    }

    /** En-tête sans tenir compte de la casse ; accepte aussi le format $_SERVER (HTTP_WEBHOOK_ID). */
    private static function header(array $headers, string $name): ?string
    {
        $server = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
        foreach ($headers as $key => $value) {
            if (strcasecmp((string)$key, $name) === 0 || $key === $server) {
                $value = is_array($value) ? implode(' ', $value) : (string)$value;
                return trim($value);
            }
        }
        return null;
    }
}
