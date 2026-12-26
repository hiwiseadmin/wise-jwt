<?php
declare(strict_types=1);

namespace wise\jwt;

use wise\jwt\signer\SignerInterface;
use wise\jwt\validator\Validator;
use wise\jwt\blacklist\BlacklistInterface;
use wise\jwt\fingerprint\TokenFingerprinter;
use wise\jwt\exception\JwtException;
use wise\jwt\exception\TokenInvalidException;
use wise\jwt\exception\SignatureInvalidException;
use wise\jwt\exception\BlacklistedException;
use think\facade\Event as ThinkEvent;
use think\facade\Cache;
use wise\support\context\ContextualLogger;

/**
 * JWT 核心类 — 签发、校验、吊销、续签
 *
 * 支持：
 * - 单令牌模式 + 双令牌模式（Access Token + Refresh Token）
 * - 设备/IP 指纹绑定（三级安全强度）
 * - 全局令牌失效（Token Version）
 * - 密钥轮换（Kid + 多密钥验签）
 */
class Jwt
{
    public const ALG_HS256 = 'HS256';
    public const ALG_HS384 = 'HS384';
    public const ALG_HS512 = 'HS512';
    public const ALG_RS256 = 'RS256';
    public const ALG_RS384 = 'RS384';
    public const ALG_RS512 = 'RS512';
    public const ALG_ES256 = 'ES256';
    public const ALG_ES384 = 'ES384';
    public const ALG_ES512 = 'ES512';
    public const ALG_EDDSA = 'EdDSA';

    /** Refresh Token payload 中的类型标记 */
    public const TYPE_REFRESH = 'refresh';

    /** 全局版本号声明名（避开宿主常用的 ver/RBAC 权限版本声明） */
    public const CLAIM_VERSION = 'jwt_ver';

    /** Token Version 构造 key 格式 */
    public const VERSION_KEY = 'jwt:version:%s:%s';

    /** Refresh Token 黑名单前缀（与 Access Token jti 隔离） */
    public const BLACKLIST_REFRESH_PREFIX = 'refresh:';

    /**
     * 黑名单过期时间戳上界：与 expires_at 列（无符号 INT）上限对齐
     * （2106-02-07 06:28:15 UTC），超出即视为非法入参
     */
    private const BLACKLIST_MAX_TIMESTAMP = 4294967295;

    public function __construct(
        protected string $algorithm,
        protected SignerInterface $signer,
        protected Validator $validator,
        protected ?BlacklistInterface $blacklist = null,
        protected string $issuer = 'wise-jwt',
        protected int $ttl = 7200,
        protected int $refreshTtl = 1800,
        protected ?string $audience = null,
        protected int $refreshTokenTtl = 2592000,
        protected bool $refreshTokenRotation = true,
        protected bool $refreshTokenFingerprint = false,
        /** 设备指纹生成器（null 表示不绑定指纹） */
        protected ?TokenFingerprinter $fingerprinter = null,
        /** 是否全局版本失效 */
        protected bool $globalRevoke = false,
        /** 备用签名器列表（密钥轮换验签） */
        protected array $fallbackSigners = [],
        /** 令牌版本号文件持久化路径（null 表示仅依赖缓存） */
        protected ?string $versionFilePath = null,
        /** 版本持久化文件损坏策略：zero（回退 0 并告警）| reject（抛异常 fail-closed） */
        protected string $versionCorruptStrategy = 'zero',
        /** 版本持久化写入失败时是否抛异常（true=fail-closed） */
        protected bool $failOnPersistError = false,
    ) {}


    /**
     * 签发 JWT
     */
    public function issue(string|int $subject, array $claims = [], ?int $ttl = null): string
    {
        $now = time();
        $expireTtl = $ttl ?? $this->ttl;

        unset($claims['typ'], $claims['fph'], $claims[self::CLAIM_VERSION]);

        $payload = array_merge($claims, [
            'iss' => $this->issuer,
            'sub' => (string) $subject,
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + $expireTtl,
            'jti' => $this->generateJti(),
        ]);

        $this->injectFingerprint($payload);
        $this->injectVersion($payload, (string) $subject);

        if ($this->audience !== null && !isset($payload['aud'])) {
            $payload['aud'] = $this->audience;
        }

        return $this->signPayload($payload);
    }

    /**
     * 内部方法：直接签发票据（Builder 使用，claims 已完整组装）
     *
     * @param array $claims  完整 claims
     * @param int   $ttl     兜底有效期（claims 未含 exp 时使用）
     * @param array $headers 自定义 header（alg/typ 不可被覆盖）
     */
    public function issueRaw(array $claims, int $ttl, array $headers = []): string
    {
        $now = time();
        if (!isset($claims['exp'])) {
            $claims['exp'] = $now + $ttl;
        }
        if (!isset($claims['jti'])) {
            $claims['jti'] = $this->generateJti();
        }

        if ($this->audience !== null && !isset($claims['aud'])) {
            $claims['aud'] = $this->audience;
        }

        $isRefresh = ($claims['typ'] ?? '') === self::TYPE_REFRESH;
        if (!$isRefresh) {
            $this->injectFingerprint($claims);
        } elseif ($this->refreshTokenFingerprint && $this->fingerprinter !== null && !isset($claims['fph'])) {
            $claims['fph'] = $this->fingerprinter->generate();
        }

        $sub = (string) ($claims['sub'] ?? '');
        if ($sub !== '') {
            $this->injectVersion($claims, $sub);
        }

        return $this->signPayload($claims, $headers);
    }


    /**
     * 签发 Token 对（Access Token + Refresh Token）
     */
    public function issuePair(
        string|int $subject,
        array $claims = [],
        ?int $accessTtl = null,
        ?int $refreshTtl = null
    ): TokenPair {
        $accessTtl = $accessTtl ?? $this->ttl;
        $refreshTtl = $refreshTtl ?? $this->refreshTokenTtl;
        $now = time();
        $subStr = (string) $subject;

        $accessToken = $this->issue($subject, $claims, $accessTtl);

        $refreshPayload = [
            'iss'  => $this->issuer,
            'sub'  => $subStr,
            'iat'  => $now,
            'nbf'  => $now,
            'exp'  => $now + $refreshTtl,
            'jti'  => $this->generateJti(),
            'typ'  => self::TYPE_REFRESH,
        ];

        if ($this->refreshTokenFingerprint && $this->fingerprinter !== null) {
            $refreshPayload['fph'] = $this->fingerprinter->generate();
        }

        $this->injectVersion($refreshPayload, $subStr);

        if ($this->audience !== null) {
            $refreshPayload['aud'] = $this->audience;
        }

        $standardKeys = ['iss', 'sub', 'iat', 'nbf', 'exp', 'jti', 'typ', 'aud', 'fph', self::CLAIM_VERSION];
        foreach ($claims as $k => $v) {
            if (!in_array($k, $standardKeys, true)) {
                $refreshPayload[$k] = $v;
            }
        }

        $refreshToken = $this->signPayload($refreshPayload);

        return new TokenPair(
            accessToken: $accessToken,
            refreshToken: $refreshToken,
            tokenType: 'Bearer',
            expiresIn: $accessTtl,
            refreshExpiresIn: $refreshTtl
        );
    }

    /**
     * 使用 Refresh Token 换取新的 Token 对
     */
    public function refreshAccessToken(string $refreshToken, array $customClaims = []): TokenPair
    {
        $payload = $this->parse($refreshToken, true);

        if (($payload['typ'] ?? '') !== self::TYPE_REFRESH) {
            throw new TokenInvalidException('非法的令牌类型，期望 Refresh Token');
        }

        $subject = (string) ($payload['sub'] ?? '');
        $oldJti = $payload['jti'] ?? '';

        if ($this->refreshTokenRotation && $this->blacklist !== null && $oldJti !== '') {
            $refreshJti = self::BLACKLIST_REFRESH_PREFIX . $oldJti;
            try {
                $reserved = $this->blacklist->reserve($refreshJti, $payload['exp'] ?? (time() + 3600));
            } catch (JwtException $e) {
                ContextualLogger::error('[JWT] Refresh Token 旋转占位失败', ['jti' => $oldJti, 'error' => $e->getMessage()]);
                throw $e;
            } catch (\Throwable $e) {
                ContextualLogger::error('[JWT] Refresh Token 旋转占位失败', ['jti' => $oldJti, 'error' => $e->getMessage()]);
                throw new JwtException('Refresh Token 旋转占位失败');
            }

            if (!$reserved) {
                ContextualLogger::warning('[JWT] Refresh Token 重放攻击检测', ['jti' => $oldJti, 'sub' => $subject]);
                ThinkEvent::trigger(new event\TokenInvalid($refreshToken, 'Refresh Token 重放攻击检测'));
                throw new BlacklistedException('Refresh Token 已被使用（疑似重放攻击）');
            }

            ThinkEvent::trigger(new event\TokenRevoked($oldJti));
        }

        $standardKeys = ['iss', 'sub', 'aud', 'iat', 'nbf', 'exp', 'jti', 'typ', 'fph', self::CLAIM_VERSION];
        $existingCustom = array_diff_key($payload, array_flip($standardKeys));
        $mergedClaims = array_merge($existingCustom, $customClaims);

        return $this->issuePair($subject, $mergedClaims);
    }

    /**
     * 吊销 Refresh Token
     */
    public function revokeRefreshToken(string $refreshToken): bool
    {
        try {
            if ($this->blacklist === null) {
                ContextualLogger::warning('[JWT] 黑名单未启用，无法吊销 Refresh Token');
                return false;
            }

            $payload = $this->parse($refreshToken, true);
            if (($payload['typ'] ?? '') !== self::TYPE_REFRESH) {
                return false;
            }

            if (isset($payload['jti'])) {
                $ok = $this->blacklist->add(self::BLACKLIST_REFRESH_PREFIX . $payload['jti'], $payload['exp'] ?? (time() + 3600));
                if (!$ok) {
                    ContextualLogger::error('[JWT] Refresh Token 吊销写入黑名单失败', ['jti' => $payload['jti']]);
                    return false;
                }
            }

            ThinkEvent::trigger(new event\TokenRevoked($payload['jti'] ?? ''));
            return true;
        } catch (JwtException) {
            return false;
        }
    }


    /**
     * 仅解码 JWT payload，不验签、不校验、不查黑名单
     *
     * 注意：此方法不进行任何安全校验，返回的 payload 不可信。
     * 仅适用于调试或需要在验签前读取 header 的场景。
     *
     * @return array|null payload 数组，解码失败返回 null
     */
    public function decode(string $token): ?array
    {
        $result = $this->decodeFull($token);
        return $result['payload'] ?? null;
    }

    /**
     * 仅解码 JWT header，不验签
     *
     * @return array|null header 数组（含 alg/typ/kid 等），解码失败返回 null
     */
    public function decodeHeader(string $token): ?array
    {
        $result = $this->decodeFull($token);
        return $result['header'] ?? null;
    }

    /**
     * 解码 JWT 的 header + payload，不验签
     *
     * 严格检查 JWT 标准三段式格式。
     *
     * @return array{header: array|null, payload: array|null}|null
     */
    public function decodeFull(string $token): ?array
    {
        $segments = explode('.', $token);
        if (count($segments) !== 3) {
            return null;
        }

        [$headerB64, $payloadB64] = $segments;

        $headerDecoded = $this->base64UrlDecode($headerB64);
        $header = json_decode($headerDecoded, true);
        if (!is_array($header)) {
            $header = null;
        }

        $payloadDecoded = $this->base64UrlDecode($payloadB64);
        $payload = json_decode($payloadDecoded, true);
        if (!is_array($payload)) {
            $payload = null;
        }

        return ['header' => $header, 'payload' => $payload];
    }


    /**
     * 解析并校验 JWT
     *
     * 默认拒绝 Refresh Token（typ=refresh），仅 Access Token 可通过；
     * 需要解析 Refresh Token 的内部调用（refreshAccessToken/revokeRefreshToken）
     * 或特殊场景显式传 $allowRefresh = true。
     *
     * @param string $token        待校验令牌
     * @param bool   $allowRefresh 是否允许 Refresh Token 通过
     * @throws JwtException
     */
    public function parse(string $token, bool $allowRefresh = false): array
    {
        ThinkEvent::trigger(new event\TokenParsing($token));

        $segments = explode('.', $token);
        if (count($segments) !== 3) {
            ThinkEvent::trigger(new event\TokenInvalid($token, '令牌格式错误'));
            throw new TokenInvalidException('令牌格式错误');
        }

        [$headerB64, $payloadB64, $signatureB64] = $segments;

        $header = json_decode($this->base64UrlDecode($headerB64), true);
        $payload = json_decode($this->base64UrlDecode($payloadB64), true);

        if (!$header || !$payload) {
            ThinkEvent::trigger(new event\TokenInvalid($token, '令牌编码无效'));
            throw new TokenInvalidException('令牌编码无效');
        }

        $tokenAlg = $header['alg'] ?? '';
        if ($tokenAlg !== $this->algorithm) {
            ContextualLogger::warning('[JWT] 算法不匹配', ['expected' => $this->algorithm, 'got' => $tokenAlg, 'sub' => $payload['sub'] ?? 'unknown']);
            ThinkEvent::trigger(new event\TokenInvalid($token, "算法不匹配: {$tokenAlg}"));
            throw new SignatureInvalidException('算法不匹配');
        }

        $signatureRaw = $this->base64UrlDecode($signatureB64);
        $verified = $this->signer->verify($headerB64, $payloadB64, $signatureRaw);

        if (!$verified && !empty($this->fallbackSigners)) {
            $tokenKid = $header['kid'] ?? null;

            $maxFallbackAttempts = $tokenKid !== null ? count($this->fallbackSigners) : 1;
            $attempts = 0;

            foreach ($this->fallbackSigners as $fbSigner) {
                if ($tokenKid !== null && $fbSigner->kid() !== $tokenKid) {
                    continue;
                }

                if (++$attempts > $maxFallbackAttempts) {
                    break;
                }

                if ($fbSigner->verify($headerB64, $payloadB64, $signatureRaw)) {
                    $verified = true;
                    break;
                }
            }
        }

        if (!$verified) {
            ContextualLogger::warning('[JWT] 签名验证失败', ['sub' => $payload['sub'] ?? 'unknown', 'alg' => $tokenAlg]);
            ThinkEvent::trigger(new event\TokenInvalid($token, '签名验证失败'));
            throw new SignatureInvalidException('签名验证失败');
        }

        if (!$allowRefresh && ($payload['typ'] ?? '') === self::TYPE_REFRESH) {
            ThinkEvent::trigger(new event\TokenInvalid($token, 'Refresh Token 不能用于接口鉴权'));
            throw new TokenInvalidException('Refresh Token 不能用于接口鉴权');
        }

        if ($this->blacklist !== null && isset($payload['jti'])) {
            $rawJti = $payload['jti'];
            if (!is_string($rawJti) || $rawJti === '') {
                ThinkEvent::trigger(new event\TokenInvalid($token, '令牌 jti 无效'));
                throw new TokenInvalidException('令牌 jti 无效');
            }

            try {
                $revoked = $this->blacklist->has($rawJti)
                    || $this->blacklist->has(self::BLACKLIST_REFRESH_PREFIX . $rawJti);
            } catch (\Throwable $e) {
                ContextualLogger::error('[JWT] 黑名单校验失败', ['error' => $e->getMessage()]);
                throw new JwtException('令牌黑名单校验失败');
            }

            if ($revoked) {
                ThinkEvent::trigger(new event\TokenInvalid($token, '令牌已被吊销'));
                throw new BlacklistedException('令牌已被吊销');
            }
        }

        try {
            $this->checkVersion($payload);
        } catch (TokenInvalidException $e) {
            ThinkEvent::trigger(new event\TokenInvalid($token, $e->getMessage()));
            throw $e;
        } catch (\Throwable $e) {
            ContextualLogger::error('[JWT] 令牌版本校验失败', ['error' => $e->getMessage()]);
            throw new JwtException('令牌版本校验失败');
        }

        try {
            $this->validator->validate($payload);
        } catch (JwtException $e) {
            ThinkEvent::trigger(new event\TokenInvalid($token, $e->getMessage()));
            throw $e;
        }

        ThinkEvent::trigger(new event\TokenParsed($token, $payload));
        return $payload;
    }

    /**
     * 仅解析并校验 Access Token（显式拒绝 Refresh Token）
     */
    public function parseAccessToken(string $token): array
    {
        return $this->parse($token, false);
    }

    /**
     * 安全解析（失败返回 null，不抛异常）
     *
     * @param string $token        待校验令牌
     * @param bool   $allowRefresh 是否允许 Refresh Token 通过（默认拒绝）
     */
    public function tryParse(string $token, bool $allowRefresh = false): ?array
    {
        try {
            return $this->parse($token, $allowRefresh);
        } catch (JwtException) {
            return null;
        }
    }

    public function ttlOf(array $payload): int
    {
        $exp = $payload['exp'] ?? 0;
        return max(0, $exp - time());
    }

    public function shouldRefresh(array $payload): bool
    {
        $exp = $payload['exp'] ?? 0;
        return $exp > 0 && ($exp - time()) < $this->refreshTtl;
    }

    public function refresh(string $token): string
    {
        $payload = $this->parse($token);

        if (!$this->shouldRefresh($payload)) {
            throw new TokenInvalidException('未进入续签窗口，不允许续签');
        }

        if ($this->blacklist !== null && isset($payload['jti'])) {
            if (!$this->blacklist->add($payload['jti'], $payload['exp'] ?? (time() + 3600))) {
                ContextualLogger::error('[JWT] 续签时旧令牌吊销失败，已中止续签', ['jti' => $payload['jti']]);
                throw new JwtException('旧令牌吊销失败，无法续签');
            }
        }

        $standardKeys = ['iss', 'sub', 'aud', 'iat', 'nbf', 'exp', 'jti', 'typ', 'fph', self::CLAIM_VERSION];
        $customClaims = array_diff_key($payload, array_flip($standardKeys));

        return $this->issue((string) ($payload['sub'] ?? ''), $customClaims);
    }

    public function revoke(string $token): bool
    {
        try {
            if ($this->blacklist === null) {
                ContextualLogger::warning('[JWT] 黑名单未启用，无法吊销令牌');
                return false;
            }

            $payload = $this->parse($token, true);
            if (!isset($payload['jti'])) {
                return false;
            }

            $ok = $this->blacklist->add($payload['jti'], $payload['exp'] ?? (time() + 3600));
            if (!$ok) {
                ContextualLogger::error('[JWT] 吊销写入黑名单失败，令牌仍可能有效', ['jti' => $payload['jti']]);
                return false;
            }

            ThinkEvent::trigger(new event\TokenRevoked($payload['jti']));
            return true;
        } catch (JwtException) {
            return false;
        }
    }

    /**
     * 批量吊销 token
     *
     * @param string[] $tokens
     * @return int 成功吊销的数量
     */
    public function revokeMany(array $tokens): int
    {
        if ($this->blacklist === null || empty($tokens)) {
            return 0;
        }

        $count = 0;
        foreach ($tokens as $token) {
            try {
                $payload = $this->parse($token, true);
                if (!isset($payload['jti'])) {
                    continue;
                }

                if (!$this->blacklist->add($payload['jti'], $payload['exp'] ?? (time() + 3600))) {
                    ContextualLogger::error('[JWT] 批量吊销写入黑名单失败', ['jti' => $payload['jti']]);
                    continue;
                }
                ThinkEvent::trigger(new event\TokenRevoked($payload['jti']));
                $count++;
            } catch (JwtException) {
                continue;
            }
        }

        return $count;
    }

    public function isRevoked(string $jti): bool
    {
        if ($this->blacklist === null || $jti === '') {
            return false;
        }

        return $this->blacklist->has($jti)
            || $this->blacklist->has(self::BLACKLIST_REFRESH_PREFIX . $jti);
    }

    /**
     * 按 jti 直接吊销（无完整 token 时使用）
     *
     * @param string $jti       令牌 ID
     * @param int    $expiresAt 黑名单过期时间戳（Unix 秒），非法时回退为默认 30 天后
     */
    public function revokeByJti(string $jti, int $expiresAt = 0): bool
    {
        if ($this->blacklist === null) {
            return false;
        }

        if ($expiresAt !== 0 && ($expiresAt <= time() || $expiresAt > self::BLACKLIST_MAX_TIMESTAMP)) {
            ContextualLogger::warning('[JWT] revokeByJti 收到非法 expiresAt，已回退为默认 30 天', [
                'jti'       => $jti,
                'expiresAt' => $expiresAt,
            ]);
            $expiresAt = 0;
        }

        if ($expiresAt === 0) {
            $expiresAt = time() + 2592000;
        }

        return $this->blacklist->add($jti, $expiresAt);
    }


    /**
     * 撤销指定用户的所有令牌（递增版本号）
     *
     * 双写策略：Cache + File，即使 cache:clear 也不会丢失版本号。
     *
     * @param string $subject 用户标识
     * @return int 新版本号
     */
    public function revokeAllBySubject(string $subject): int
    {
        $lock = $this->acquireVersionLock($subject);

        try {
            $versionKey = $this->getVersionCacheKey($subject);

            $current = $this->getVersion($subject);

            $newVersion = (int) Cache::inc($versionKey);

            if ($newVersion <= $current) {
                $newVersion = $current + 1;
                Cache::set($versionKey, $newVersion);
            }

            $persisted = $this->writeVersionToFile($subject, $newVersion);
            if (!$persisted && $this->failOnPersistError) {
                throw new JwtException('令牌版本持久化失败');
            }

            ContextualLogger::info('[JWT] 全局吊销用户令牌', ['sub' => $subject, 'new_version' => $newVersion]);
            return $newVersion;
        } finally {
            $this->releaseVersionLock($lock);
        }
    }

    /**
     * 获取用户的当前令牌版本号
     *
     * 读取顺序：Cache（热）→ File（冷持久化）→ 回写 Cache。
     */
    public function getVersion(string $subject): int
    {
        $cacheKey = $this->getVersionCacheKey($subject);
        $version = Cache::get($cacheKey);

        if ($version !== null) {
            return (int) $version;
        }

        $version = $this->readVersionFromFile($subject);
        if ($version === null) {
            throw new JwtException('令牌版本持久化文件损坏');
        }

        Cache::set($cacheKey, $version);

        return $version;
    }

    /**
     * 设置用户的令牌版本号
     *
     * 双写策略：Cache + File。
     */
    public function setVersion(string $subject, int $version): void
    {
        Cache::set($this->getVersionCacheKey($subject), $version);
        if (!$this->writeVersionToFile($subject, $version) && $this->failOnPersistError) {
            throw new JwtException('令牌版本持久化失败');
        }
    }

    /**
     * 注入版本号到 payload（使用 jwt_ver，避开宿主常用 ver 声明）
     */
    protected function injectVersion(array &$payload, string $subject): void
    {
        if ($this->globalRevoke) {
            $payload[self::CLAIM_VERSION] = $this->getVersion($subject);
        }
    }

    /**
     * 检查 payload 中的版本号
     */
    protected function checkVersion(array $payload): void
    {
        if (!$this->globalRevoke || !isset($payload['sub'])) {
            return;
        }

        $currentVersion = $this->getVersion($payload['sub']);
        $tokenVersion = $payload[self::CLAIM_VERSION] ?? null;

        if (!isset($payload[self::CLAIM_VERSION]) || (int) $tokenVersion !== $currentVersion) {
            ContextualLogger::info('[JWT] 令牌版本已失效', ['sub' => $payload['sub'], 'token_ver' => $tokenVersion, 'current_ver' => $currentVersion]);
            throw new TokenInvalidException('令牌已全局失效');
        }
    }

    /**
     * 获取版本号缓存键
     */
    protected function getVersionCacheKey(string $subject): string
    {
        return sprintf(self::VERSION_KEY, $this->issuer, $subject);
    }

    /**
     * 获取版本号文件持久化路径
     *
     * 文件名格式：{issuer}_{md5(subject)}.json
     * 对 subject 做 md5、对 issuer 做字符清洗，避免路径分隔符/非法字符问题。
     */
    protected function getVersionFilePath(string $subject): string
    {
        $dir = rtrim((string) $this->versionFilePath, '/\\');
        $dir = $dir === '' ? '' : $dir . DIRECTORY_SEPARATOR;

        $issuer = preg_replace('/[^A-Za-z0-9_.-]/', '_', $this->issuer);
        $issuer = ($issuer === null || $issuer === '') ? 'jwt' : $issuer;

        return $dir . $issuer . '_' . md5($subject) . '.json';
    }

    /**
     * 从文件持久化层读取版本号
     *
     * @return int|null 版本号（文件不存在返回 0）；返回 null 表示文件损坏且策略为 reject
     */
    protected function readVersionFromFile(string $subject): ?int
    {
        if ($this->versionFilePath === null) {
            return 0;
        }

        $filePath = $this->getVersionFilePath($subject);
        if (!file_exists($filePath)) {
            return 0;
        }

        $raw = @file_get_contents($filePath);
        $data = (is_string($raw) && trim($raw) !== '') ? json_decode($raw, true) : null;

        if (!is_array($data) || !isset($data['version']) || !is_numeric($data['version'])) {
            ContextualLogger::error('[JWT] 版本持久化文件损坏', [
                'subject' => $subject,
                'file'    => $filePath,
                'strategy' => $this->versionCorruptStrategy,
            ]);

            if ($this->versionCorruptStrategy === 'reject') {
                return null;
            }

            return 0;
        }

        return (int) $data['version'];
    }

    /**
     * 写入版本号到文件持久化层
     *
     * 自动创建目录；写入失败记录日志并返回 false。
     */
    protected function writeVersionToFile(string $subject, int $version): bool
    {
        if ($this->versionFilePath === null) {
            return true;
        }

        try {
            $filePath = $this->getVersionFilePath($subject);
            $dir = dirname($filePath);
            if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
                ContextualLogger::error('[JWT] 版本号持久化目录创建失败', ['sub' => $subject, 'dir' => $dir]);
                return false;
            }

            $payload = (string) json_encode([
                'issuer'     => $this->issuer,
                'subject'    => $subject,
                'version'    => $version,
                'updated_at' => date('Y-m-d H:i:s'),
            ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

            $tmp = $filePath . '.' . bin2hex(random_bytes(4)) . '.tmp';

            if (@file_put_contents($tmp, $payload) === false) {
                ContextualLogger::error('[JWT] 版本号文件写入失败', [
                    'sub' => $subject, 'version' => $version, 'file' => $filePath,
                ]);
                return false;
            }

            if (!@rename($tmp, $filePath)) {
                @unlink($tmp);
                ContextualLogger::error('[JWT] 版本号文件重命名失败', [
                    'sub' => $subject, 'version' => $version, 'file' => $filePath,
                ]);
                return false;
            }

            return true;
        } catch (\Throwable $e) {
            ContextualLogger::error('[JWT] 版本号文件持久化失败', ['sub' => $subject, 'version' => $version, 'error' => $e->getMessage()]);
            return false;
        }
    }

    /**
     * 获取同一 subject 的版本持久化文件锁（file 缓存下保证并发递增串行）
     *
     * @return resource|null
     */
    protected function acquireVersionLock(string $subject)
    {
        if ($this->versionFilePath === null) {
            return null;
        }

        try {
            $filePath = $this->getVersionFilePath($subject);
            $dir = dirname($filePath);
            if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
                return null;
            }

            $handle = @fopen($filePath . '.lock', 'c');
            if ($handle === false) {
                return null;
            }

            if (!@flock($handle, LOCK_EX)) {
                @fclose($handle);
                return null;
            }

            return $handle;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * 释放版本持久化文件锁
     *
     * @param resource|null $handle
     */
    protected function releaseVersionLock($handle): void
    {
        if (is_resource($handle)) {
            @flock($handle, LOCK_UN);
            @fclose($handle);
        }
    }


    /**
     * 注入设备指纹到 payload
     */
    protected function injectFingerprint(array &$payload): void
    {
        if ($this->fingerprinter !== null && !isset($payload['fph'])) {
            $payload['fph'] = $this->fingerprinter->generate();
        }
    }


    /**
     * 添加备用签名器（密钥轮换用）
     */
    public function addFallbackSigner(SignerInterface $signer): self
    {
        $this->fallbackSigners[] = $signer;
        return $this;
    }

    /**
     * 设置备用签名器列表
     */
    public function setFallbackSigners(array $signers): self
    {
        $this->fallbackSigners = $signers;
        return $this;
    }

    /**
     * 获取所有签名器（含主密钥和备用密钥）
     */
    public function getAllSigners(): array
    {
        return array_merge([$this->signer], $this->fallbackSigners);
    }


    public function builder(): Builder
    {
        return new Builder($this);
    }

    public function getAlgorithm(): string     { return $this->algorithm; }
    public function getIssuer(): string         { return $this->issuer; }
    public function getTtl(): int               { return $this->ttl; }
    public function getRefreshTokenTtl(): int   { return $this->refreshTokenTtl; }
    public function getFingerprinter(): ?TokenFingerprinter { return $this->fingerprinter; }
    public function isGlobalRevokeEnabled(): bool { return $this->globalRevoke; }
    public function getSigner(): SignerInterface { return $this->signer; }
    public function getValidator(): Validator     { return $this->validator; }


    /**
     * 对完整的 payload 执行 Base64URL 编码 + 签名，返回完整 token 字符串。
     *
     * 统一 issue() / issueRaw() / issuePair() 的签名流程，避免重复代码。
     *
     * @param array $payload 完整 claims
     * @param array $headers 自定义 header（alg/typ 由引擎强制写入，不可被覆盖）
     */
    protected function signPayload(array $payload, array $headers = []): string
    {
        ThinkEvent::trigger(new event\TokenIssuing($payload));

        $header = array_merge($headers, ['alg' => $this->algorithm, 'typ' => 'JWT']);
        if (!isset($header['kid']) && ($kid = $this->signer->kid())) {
            $header['kid'] = $kid;
        }
        $headerB64 = $this->base64UrlEncode(json_encode($header, JSON_UNESCAPED_SLASHES));
        $payloadB64 = $this->base64UrlEncode(json_encode($payload, JSON_UNESCAPED_SLASHES));
        $signature = $this->signer->sign($headerB64, $payloadB64);
        $signatureB64 = $this->base64UrlEncode($signature);

        $token = implode('.', [$headerB64, $payloadB64, $signatureB64]);

        ThinkEvent::trigger(new event\TokenIssued($token, $payload));
        return $token;
    }

    /**
     * 运行时覆盖 Refresh Token Rotation 设置（Builder 使用）
     */
    public function setRotation(bool $enabled): self
    {
        $this->refreshTokenRotation = $enabled;
        return $this;
    }

    /**
     * 运行时覆盖 Refresh Token 指纹绑定（Builder 使用）
     */
    public function setRefreshTokenFingerprint(bool $enabled): self
    {
        $this->refreshTokenFingerprint = $enabled;
        return $this;
    }

    /**
     * 运行时覆盖 audience（Builder 使用）
     */
    public function setAudience(?string $audience): self
    {
        $this->audience = $audience;
        return $this;
    }

    /**
     * 获取黑名单实例（命令/管理工具使用）
     */
    public function getBlacklist(): ?BlacklistInterface
    {
        return $this->blacklist;
    }

    protected function generateJti(): string
    {
        return bin2hex(random_bytes(16));
    }

    protected function base64UrlEncode(string $data): string
    {
        return str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($data));
    }

    protected function base64UrlDecode(string $data): string
    {
        $remainder = strlen($data) % 4;
        if ($remainder) {
            $data .= str_repeat('=', 4 - $remainder);
        }

        $decoded = base64_decode(str_replace(['-', '_'], ['+', '/'], $data), true);

        return $decoded !== false ? $decoded : '';
    }
}
