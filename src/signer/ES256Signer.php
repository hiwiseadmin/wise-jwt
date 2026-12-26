<?php
declare(strict_types=1);

namespace wise\jwt\signer;

use wise\jwt\exception\SignatureInvalidException;

/**
 * ES256 签名器 — ECDSA P-256 + SHA256
 */
class ES256Signer extends AbstractSigner
{
    use EcdsaDerTrait;
    use ValidatesKeys;
    use CachesOpenSslKeys;

    public const ALG = 'ES256';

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
            throw new SignatureInvalidException('无效的 ECDSA 私钥');
        }
        $success = openssl_sign(
            $headerB64 . '.' . $payloadB64,
            $signature,
            $key,
            OPENSSL_ALGO_SHA256
        );
        if (!$success) {
            throw new SignatureInvalidException('ECDSA 签名失败');
        }
        return $this->derToRaw($signature, 32);
    }

    public function verify(string $headerB64, string $payloadB64, string $signatureB64): bool
    {
        $key = $this->publicKeyResource($this->publicKey);
        if ($key === false) {
            return false;
        }
        $derSignature = $this->rawToDer($signatureB64);
        $result = openssl_verify(
            $headerB64 . '.' . $payloadB64,
            $derSignature,
            $key,
            OPENSSL_ALGO_SHA256
        ) === 1;
        return $result;
    }

}
