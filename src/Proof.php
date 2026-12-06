<?php

declare(strict_types=1);

namespace ProtonURL;

/**
 * Vérification des preuves de suppression v2 : signature ECDSA P-256 (SHA-256) sur
 * « url|hash|deleted_at|reason », avec la clé publique de protonURL. Même contrôle que la page
 * https://protonurl.com/en/verify-proof.html et que OpenSSL.
 */
final class Proof
{
    /** Clé publique des preuves v2, identique à https://protonurl.com/public-key.pem */
    public const PUBLIC_KEY_PEM = <<<'PEM'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbJLP9N41IZFPf7KDmZ1SA6diznyN
IN0eXqw5ZB9+6ECiswfeB1FP2bPCBn05kAyAhzyHrQhXWBZ3zokZmyOpgg==
-----END PUBLIC KEY-----
PEM;

    public static function signedData(array $proof): string
    {
        return implode('|', [$proof['url'], $proof['hash'], $proof['deleted_at'], $proof['reason']]);
    }

    /**
     * Vérifie une preuve (objet « data » renvoyé par l'API, ou la réponse complète).
     *
     * @return array{valid: bool, signed: bool} signed=false : preuve v1, non signée, non vérifiable
     */
    public static function verify(array $proof, string $publicKeyPem = self::PUBLIC_KEY_PEM): array
    {
        $p = isset($proof['status'], $proof['data']) && is_array($proof['data']) ? $proof['data'] : $proof;
        if (!isset($p['url'], $p['hash']) || !is_string($p['url']) || !is_string($p['hash'])) {
            throw new \InvalidArgumentException('Not a protonURL deletion proof.');
        }
        if ((int)($p['version'] ?? 1) !== 2 || empty($p['signature'])) {
            return ['valid' => false, 'signed' => false];
        }
        $signature = base64_decode((string)$p['signature'], true);
        if ($signature === false) {
            return ['valid' => false, 'signed' => true];
        }
        $ok = openssl_verify(self::signedData($p), $signature, $publicKeyPem, OPENSSL_ALGO_SHA256);
        return ['valid' => $ok === 1, 'signed' => true];
    }
}
