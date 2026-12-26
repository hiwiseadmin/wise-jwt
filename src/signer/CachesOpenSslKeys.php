<?php
declare(strict_types=1);

namespace wise\jwt\signer;

/**
 * 缓存解析后的 OpenSSL 密钥句柄
 *
 * 签名器实例会被 Jwt / 容器缓存复用，缓存句柄可避免每次签/验都重新解析 PEM；
 * 以 PEM 字符串为键，若密钥被替换会重新解析。
 */
trait CachesOpenSslKeys
{
    /** @var \OpenSSLAsymmetricKey|false|null */
    private $cachedPrivateKey = null;

    private ?string $cachedPrivateKeyPem = null;

    private bool $privateKeyResolved = false;

    /** @var \OpenSSLAsymmetricKey|false|null */
    private $cachedPublicKey = null;

    private ?string $cachedPublicKeyPem = null;

    private bool $publicKeyResolved = false;

    /**
     * @return \OpenSSLAsymmetricKey|false
     */
    protected function privateKeyResource(string $pem)
    {
        if (!$this->privateKeyResolved || $this->cachedPrivateKeyPem !== $pem) {
            $this->cachedPrivateKeyPem = $pem;
            $this->cachedPrivateKey = @openssl_pkey_get_private($pem);
            $this->privateKeyResolved = true;
        }

        return $this->cachedPrivateKey;
    }

    /**
     * @return \OpenSSLAsymmetricKey|false
     */
    protected function publicKeyResource(string $pem)
    {
        if (!$this->publicKeyResolved || $this->cachedPublicKeyPem !== $pem) {
            $this->cachedPublicKeyPem = $pem;
            $this->cachedPublicKey = @openssl_pkey_get_public($pem);
            $this->publicKeyResolved = true;
        }

        return $this->cachedPublicKey;
    }
}
