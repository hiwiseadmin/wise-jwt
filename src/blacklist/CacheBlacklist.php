<?php
declare(strict_types=1);

namespace wise\jwt\blacklist;

use think\facade\Cache;
use wise\support\context\ContextualLogger;

/**
 * 缓存黑名单 — 基于 ThinkPHP Cache
 */
class CacheBlacklist extends AbstractBlacklist
{
    public function add(string $jti, int $expiresAt): bool
    {
        $ttl = max(60, $expiresAt - time());
        return Cache::set($this->key($jti), 1, $ttl);
    }

    /** @var bool 非原子后端告警是否已发出（进程内一次） */
    private static bool $nonAtomicWarned = false;

    public function reserve(string $jti, int $expiresAt): bool
    {
        $ttl = max(60, $expiresAt - time());

        $atomic = $this->tryAtomicReserve($this->key($jti), $ttl);
        if ($atomic !== null) {
            return $atomic;
        }

        if (!self::$nonAtomicWarned) {
            self::$nonAtomicWarned = true;
            ContextualLogger::warning(
                '[JWT] 黑名单后端不支持原子 SETNX，Refresh Token 旋转在并发下可能被双花；'
                . '请将 wise-jwt.blacklist.driver 设为 redis 或 database'
            );
        }

        if ($this->has($jti)) {
            return false;
        }

        return $this->add($jti, $expiresAt);
    }

    /**
     * 尝试使用 Redis 原生 SET NX EX 完成原子占位。
     *
     * 返回 null 表示当前缓存驱动不是 Redis，调用方应走降级路径。
     */
    protected function tryAtomicReserve(string $name, int $ttl): ?bool
    {
        try {
            $driver = Cache::store();
            if (!$driver instanceof \think\cache\driver\Redis) {
                return null;
            }

            $handler = $driver->handler();
            $key = $driver->getCacheKey($name);

            if ($handler instanceof \Redis) {
                return $handler->set($key, '1', ['nx', 'ex' => $ttl]) === true;
            }

            if (class_exists(\Predis\Client::class) && $handler instanceof \Predis\Client) {
                $result = $handler->set($key, '1', 'EX', $ttl, 'NX');
                return $result !== null && (string) $result === 'OK';
            }

            return null;
        } catch (\Throwable) {
            return null;
        }
    }

    public function has(string $jti): bool
    {
        return Cache::has($this->key($jti));
    }

    public function remove(string $jti): bool
    {
        return Cache::delete($this->key($jti));
    }

    public function purge(): int
    {
        return 0;
    }

    public function flush(): int
    {
        return 0;
    }

    public function count(): int
    {
        return 0;
    }
}
