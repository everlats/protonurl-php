<?php

declare(strict_types=1);

namespace ProtonURL;

/**
 * Chiffrement de bout en bout, identique au site et au SDK JavaScript : un lien créé ici
 * s'ouvre dans le navigateur, et inversement.
 *
 * Blob envoyé au serveur : [version, 1 octet][IV, 12 octets][données chiffrées + tag GCM, 16 octets]
 * Contenu chiffré       : [longueur de l'en-tête, 4 octets big-endian][en-tête JSON][octets du fichier]
 * Clé                   : 32 octets aléatoires, en base64url (43 caractères) après le « # » du lien.
 * Avec un mot de passe  : clé AES = PBKDF2-SHA-256(mot de passe, sel = clé du lien, 310 000 itérations).
 */
final class Crypto
{
    public const PAYLOAD_VERSION = 1;
    public const PBKDF2_ITERATIONS = 310000;
    private const SECRET_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.!@#%+=';

    /**
     * Chiffre un texte et/ou un fichier.
     *
     * @return array{blob: string, keyText: string} blob binaire à envoyer, clé à placer après « # »
     */
    public static function encryptPayload(
        string $text = '',
        ?string $fileBytes = null,
        ?string $fileName = null,
        ?string $fileType = null,
        string $password = '',
    ): array {
        $raw = random_bytes(32);
        $header = json_encode([
            'v'    => self::PAYLOAD_VERSION,
            'text' => $text,
            'name' => $fileBytes !== null ? $fileName : null,
            'type' => $fileBytes !== null ? ($fileType ?: 'application/octet-stream') : null,
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);

        $plain = pack('N', strlen($header)) . $header . ($fileBytes ?? '');
        $iv = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($plain, 'aes-256-gcm', self::deriveKey($raw, $password), OPENSSL_RAW_DATA, $iv, $tag, '', 16);
        if ($cipher === false) {
            throw new \RuntimeException('Encryption failed.');
        }
        return ['blob' => chr(self::PAYLOAD_VERSION) . $iv . $cipher . $tag, 'keyText' => self::toBase64Url($raw)];
    }

    /**
     * Déchiffre un blob.
     *
     * @return array{header: array, fileBytes: string}
     * @throws ProtonURLException decryption_failed si la clé ou le mot de passe ne correspondent pas
     */
    public static function decryptPayload(string $blob, string $rawKey, string $password = ''): array
    {
        if (strlen($blob) < 1 + 12 + 16 || ord($blob[0]) !== self::PAYLOAD_VERSION) {
            throw new ProtonURLException('decryption_failed', 'Unsupported or damaged payload.');
        }
        $plain = openssl_decrypt(substr($blob, 13, -16), 'aes-256-gcm', self::deriveKey($rawKey, $password),
            OPENSSL_RAW_DATA, substr($blob, 1, 12), substr($blob, -16));
        if ($plain === false || strlen($plain) < 4) {
            throw new ProtonURLException('decryption_failed', 'Decryption failed: wrong password or damaged key.');
        }
        $length = unpack('N', substr($plain, 0, 4))[1];
        $header = json_decode(substr($plain, 4, $length), true);
        if (!is_array($header)) {
            throw new ProtonURLException('decryption_failed', 'Decryption failed: invalid header.');
        }
        return ['header' => $header, 'fileBytes' => substr($plain, 4 + $length)];
    }

    private static function deriveKey(string $raw, string $password): string
    {
        return $password === '' ? $raw : hash_pbkdf2('sha256', $password, $raw, self::PBKDF2_ITERATIONS, 32, true);
    }

    public static function toBase64Url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /** Clé du lien (43 caractères base64url) → 32 octets, ou null si elle est invalide. */
    public static function fromBase64Url(string $text): ?string
    {
        if (!preg_match('/^[A-Za-z0-9_-]{43}$/', $text)) {
            return null;
        }
        $raw = base64_decode(strtr($text, '-_', '+/') . '=', true);
        return $raw !== false && strlen($raw) === 32 ? $raw : null;
    }

    /**
     * Découpe un lien protonURL : identifiant (24 caractères pour un lien de bout en bout,
     * 64 hexadécimaux pour un lien chiffré côté serveur) et clé éventuelle après le « # ».
     * Accepte aussi un identifiant seul.
     *
     * @return array{id: string, keyText: ?string, e2e: bool}|null
     */
    public static function parseLink(string $link): ?array
    {
        $s = trim($link);
        if (!preg_match('~^(?:https?://)?(?:www\.)?protonurl\.com/(?:[a-z]{2}/)?([a-z0-9]{24}|[a-f0-9]{64})(?:#([A-Za-z0-9_-]+))?$~', $s, $m)
            && !preg_match('~^([a-z0-9]{24}|[a-f0-9]{64})(?:#([A-Za-z0-9_-]+))?$~', $s, $m)) {
            return null;
        }
        return ['id' => $m[1], 'keyText' => $m[2] ?? null, 'e2e' => strlen($m[1]) === 24];
    }

    /** Secret aléatoire sans biais (rejet des octets au-delà du plus grand multiple de l'alphabet). */
    public static function generateSecret(int $length = 32, string $alphabet = self::SECRET_CHARS): string
    {
        if ($length < 1 || $length > 1024) {
            throw new \InvalidArgumentException('length must be between 1 and 1024');
        }
        $n = strlen($alphabet);
        $max = 256 - (256 % $n);
        $out = '';
        while (strlen($out) < $length) {
            foreach (str_split(random_bytes($length * 2)) as $c) {
                $b = ord($c);
                if ($b < $max && strlen($out) < $length) {
                    $out .= $alphabet[$b % $n];
                }
            }
        }
        return $out;
    }
}
