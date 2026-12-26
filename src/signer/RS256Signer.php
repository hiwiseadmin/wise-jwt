<?php
declare(strict_types=1);

namespace wise\jwt\signer;

use wise\jwt\exception\SignatureInvalidException;

/**
 * RS256 签名器 — RSA-SHA256
 */
class RS256Signer extends AbstractSigner
{
    use ValidatesKeys;
    use CachesOpenSslKeys;

    public const ALG = 'RS256';

    public function __construct(
        protected string $privateKey,
        protected string $publicKey
    ) {
        $this->validateKeys($this->privateKey, $this->publicKey, self::ALG);
    }

    public function algorithm(): string { return self::ALG; }

    public function sign(string $headerB64, string $payloadB64): string
    {
        $key = $this->privateKeyResource($this->privateKey);
        if ($key === false) {
            throw new SignatureInvalidException('无效的 RSA 私钥');
        }
        $success = openssl_sign(
            $headerB64 . '.' . $payloadB64,
            $signature,
            $key,
            OPENSSL_ALGO_SHA256
        );
        if (!$success) {
            throw new SignatureInvalidException('OpenSSL 签名失败');
        }
        return $signature;
    }

    public function verify(string $headerB64, string $payloadB64, string $signatureB64): bool
    {
        $key = $this->publicKeyResource($this->publicKey);
        if ($key === false) {
            return false;
        }
        return openssl_verify(
            $headerB64 . '.' . $payloadB64,
            $signatureB64,
            $key,
            OPENSSL_ALGO_SHA256
        ) === 1;
    }
}
