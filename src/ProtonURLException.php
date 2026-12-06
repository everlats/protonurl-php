<?php

declare(strict_types=1);

namespace ProtonURL;

/**
 * Erreur du SDK. $errorCode : not_found | unauthorized | forbidden | quota_exceeded | invalid_link
 * | decryption_failed | invalid_signature | http_error | network_error.
 */
class ProtonURLException extends \RuntimeException
{
    public function __construct(
        public readonly string $errorCode,
        string $message,
        public readonly ?int $status = null,
    ) {
        parent::__construct($message, $status ?? 0);
    }
}
