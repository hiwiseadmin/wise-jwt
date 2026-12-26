<?php
declare(strict_types=1);

namespace wise\jwt\fingerprint;

use wise\support\context\ContextualLogger;
use wise\support\context\RequestContext;

/**
 * Token 指纹生成器
 *
 * 签发时绑定设备/IP 指纹，解析时校验。
 * 支持三级安全强度：
 * - LOW：仅 User-Agent
 * - MEDIUM：User-Agent + IP
 * - HIGH：User-Agent + IP + Language + Encoding
 */
class TokenFingerprinter
{
    public const LEVEL_LOW = 'LOW';
    public const LEVEL_MEDIUM = 'MEDIUM';
    public const LEVEL_HIGH = 'HIGH';

    protected string $level;

    /**
     * 请求上下文（由中间件/控制器注入）
     *
     * ⚠️ 本实例是 worker 级共享对象（JwtGuardManager → Jwt → 本类），
     * 直接只存实例属性会让常驻进程把上一个请求的 UA/IP 带进下一个请求。
     * 因此同时写入 RequestContext（按协程/请求隔离），读取时优先取请求级数据。
     *
     * @var array|null
     */
    protected ?array $context = null;

    /** @var bool 空上下文告警是否已发出（进程内一次，避免高频调用刷日志） */
    private static bool $emptyContextWarned = false;

    public function __construct(string $level = self::LEVEL_MEDIUM)
    {
        $this->level = $level;
    }

    /**
     * 设置请求上下文
     *
     * 存在 RequestContext 时只写入请求级容器，不保存到实例属性，
     * 避免容器缓存的单例在常驻运行时把上一个请求的 UA/IP 带到下一个请求。
     */
    public function setContext(array $context): self
    {
        if (class_exists(RequestContext::class)) {
            RequestContext::set('jwt_fingerprint_context', $context);
        } else {
            $this->context = $context;
        }

        return $this;
    }

    /**
     * 读取当前请求上下文
     *
     * 存在 RequestContext 时只读请求级容器：缺失即返回空数组，绝不回退实例属性
     * （否则 RequestContext::clear() 后会复用上一个请求的残留上下文）。
     * 仅在无 RequestContext 的独立环境中回退实例属性。
     */
    protected function context(): array
    {
        if (class_exists(RequestContext::class)) {
            $scoped = RequestContext::get('jwt_fingerprint_context');
            return is_array($scoped) ? $scoped : [];
        }

        return $this->context ?? [];
    }

    /**
     * 设置安全强度
     */
    public function setLevel(string $level): self
    {
        $this->level = $level;
        return $this;
    }

    /**
     * 从当前请求生成指纹
     *
     * @return string SHA-256 哈希
     */
    public function generate(): string
    {
        return $this->buildFromContext($this->context() ?: $this->detectContext());
    }

    /**
     * 从指定上下文生成指纹
     */
    public function generateFrom(array $context): string
    {
        return $this->buildFromContext($context);
    }

    /**
     * 校验指纹是否匹配
     */
    public function verify(string $expectedFingerprint, ?array $context = null): bool
    {
        $actual = $context !== null
            ? $this->buildFromContext($context)
            : $this->generate();

        return hash_equals($expectedFingerprint, $actual);
    }

    /**
     * 获取当前安全强度
     */
    public function getLevel(): string
    {
        return $this->level;
    }

    /**
     * 从上下文构建指纹
     */
    protected function buildFromContext(array $ctx): string
    {
        $parts = [];

        switch ($this->level) {
            case self::LEVEL_HIGH:
                $parts[] = $ctx['ua'] ?? $ctx['user_agent'] ?? '';
                $parts[] = $ctx['lang'] ?? $ctx['accept_language'] ?? '';
                $parts[] = $ctx['encoding'] ?? $ctx['accept_encoding'] ?? '';
                $parts[] = $ctx['ip'] ?? $ctx['remote_addr'] ?? '';
                break;
            case self::LEVEL_MEDIUM:
                $parts[] = $ctx['ua'] ?? $ctx['user_agent'] ?? '';
                $parts[] = $ctx['ip'] ?? $ctx['remote_addr'] ?? '';
                break;
            case self::LEVEL_LOW:
            default:
                $parts[] = $ctx['ua'] ?? $ctx['user_agent'] ?? '';
                break;
        }

        $raw = implode('|', $parts);
        if (trim(str_replace('|', '', $raw)) === '') {
            if (!self::$emptyContextWarned) {
                self::$emptyContextWarned = true;
                ContextualLogger::warning('[JWT] 指纹生成上下文为空，绑定保护已退化为固定值', ['level' => $this->level]);
            }
            return hash('sha256', 'empty-context-' . $this->level);
        }

        return hash('sha256', $raw);
    }

    /**
     * 自动检测当前请求上下文
     *
     * 仅从当前请求对象读取（FPM + Swoole 兼容）；不回退 $_SERVER，
     * 避免常驻运行时读到上一个请求的残留值。
     */
    protected function detectContext(): array
    {
        $server = self::getServerParams();

        return [
            'ua'       => $server['HTTP_USER_AGENT'] ?? '',
            'lang'     => $server['HTTP_ACCEPT_LANGUAGE'] ?? '',
            'encoding' => $server['HTTP_ACCEPT_ENCODING'] ?? '',
            'ip'       => $server['REMOTE_ADDR'] ?? '',
        ];
    }

    /**
     * 获取 server 参数（FPM + Swoole 兼容）
     */
    private static function getServerParams(): array
    {
        try {
            $request = request();
            $server = $request->server();
            if (!empty($server)) {
                return $server;
            }
        } catch (\Throwable) {
        }

        return [];
    }
}
