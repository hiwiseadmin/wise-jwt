<?php

declare(strict_types=1);

namespace wise\jwt\throttle;

use wise\support\rate\RateLimiter as SupportRateLimiter;

/**
 * JWT 频率限制器 — 兼容适配器
 *
 * 实际限流逻辑已委托至 {@see \wise\support\rate\RateLimiter}。
 * 本类保留旧版 API（key 作为方法参数）以保持向后兼容。
 *
 * 用法：
 * $limiter = new RateLimiter(5, 60, 'jwt:throttle:');
 * $limiter->tooManyAttempts('ip:192.168.1.1');
 * $limiter->hit('ip:192.168.1.1');
 *
 * @package wise\jwt\throttle
 */
class RateLimiter
{
    private int $maxAttempts;
    private int $decaySeconds;
    private string $prefix;

    /**
     * 限流使用的缓存 store（空 = 自动探测：有 redis 用 redis，否则跟随默认）
     *
     * @var string
     */
    private string $store;

    /** 已解析的 store（配置静态，避免每次请求重复读取 cache.stores） */
    private ?string $resolvedStore = null;

    public function __construct(
        int $maxAttempts = 5,
        int $decaySeconds = 60,
        string $prefix = 'jwt:throttle:',
        string $store = ''
    ) {
        $this->maxAttempts  = $maxAttempts;
        $this->decaySeconds = $decaySeconds;
        $this->prefix       = $prefix;
        $this->store        = $store;
    }

    /**
     * 记录一次尝试，返回剩余次数
     */
    public function hit(string $key): int
    {
        return $this->limiter($key)->hit();
    }

    /**
     * 检查是否超限
     */
    public function tooManyAttempts(string $key): bool
    {
        return $this->limiter($key)->tooManyAttempts();
    }

    /**
     * 获取剩余尝试次数
     */
    public function remaining(string $key): int
    {
        return $this->limiter($key)->remaining();
    }

    /**
     * 获取冷却剩余秒数（仅在已超限时有效）
     */
    public function cooldown(string $key): int
    {
        return $this->limiter($key)->cooldown();
    }

    /**
     * 重置计数
     */
    public function clear(string $key): void
    {
        $this->limiter($key)->clear();
    }

    /**
     * 获取限流配置
     */
    public function getConfig(): array
    {
        return [
            'max_attempts'  => $this->maxAttempts,
            'decay_seconds' => $this->decaySeconds,
        ];
    }

    /**
     * 构建底层限流器实例
     */
    private function limiter(string $key): SupportRateLimiter
    {
        $limiter = SupportRateLimiter::for($this->maxAttempts, $this->decaySeconds)
            ->withPrefix($this->prefix)
            ->by($key);

        $store = $this->resolveStore();

        return $store !== '' ? $limiter->via($store) : $limiter;
    }

    /**
     * 解析应使用的缓存 store
     *
     * 优先显式配置；否则在宿主定义了 redis store 时自动选用（原子 INCR）；
     * 都没有则返回空串，退回支撑层的默认实现（并在其内部告警）。
     */
    private function resolveStore(): string
    {
        if ($this->resolvedStore !== null) {
            return $this->resolvedStore;
        }

        if ($this->store !== '') {
            return $this->resolvedStore = $this->store;
        }

        try {
            if (!function_exists('config')) {
                return $this->resolvedStore = '';
            }

            $stores = (array) config('cache.stores', []);

            return $this->resolvedStore = isset($stores['redis']) ? 'redis' : '';
        } catch (\Throwable) {
            return $this->resolvedStore = '';
        }
    }
}
