<?php
declare(strict_types=1);

namespace wise\jwt\blacklist;

use think\facade\Cache;
use wise\jwt\exception\JwtException;

/**
 * Redis 黑名单 — 基于 Redis Sorted Set，支持 purge 清理过期条目
 */
class RedisBlacklist extends AbstractBlacklist
{
    /** 惰性清理触发概率（百分比，0-100） */
    protected int $cleanupProbability = 5;

    public function __construct(string $prefix = 'jwt:blacklist:', int $cleanupProbability = 5)
    {
        parent::__construct($prefix);
        $this->setCleanupProbability($cleanupProbability);
    }

    /**
     * 设置惰性清理概率（0=禁用概率性清理，100=每次都清理）
     */
    public function setCleanupProbability(int $probability): self
    {
        $this->cleanupProbability = max(0, min(100, $probability));
        return $this;
    }

    protected function redis()
    {
        try {
            $handler = Cache::store('redis')->handler();
        } catch (\Throwable $e) {
            throw new JwtException('Redis 黑名单后端不可用：' . $e->getMessage());
        }

        if (!is_object($handler)) {
            throw new JwtException('Redis 黑名单后端不可用');
        }

        return $handler;
    }

    /**
     * 统一包装 Redis 调用异常为 JwtException
     */
    protected function guard(callable $fn)
    {
        try {
            return $fn($this->redis());
        } catch (JwtException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new JwtException('Redis 黑名单后端不可用：' . $e->getMessage());
        }
    }

    public function add(string $jti, int $expiresAt): bool
    {
        $this->guard(fn ($r) => $r->zAdd($this->prefix . 'set', $expiresAt, $jti));

        return true;
    }

    public function reserve(string $jti, int $expiresAt): bool
    {
        $key = $this->prefix . 'set';

        return (bool) $this->guard(function ($r) use ($key, $jti, $expiresAt) {
            if ($r instanceof \Redis) {
                return $r->zAdd($key, ['nx'], $expiresAt, $jti);
            }

            if (class_exists(\Predis\Client::class) && $r instanceof \Predis\Client) {
                if (method_exists($r, 'executeRaw')) {
                    return (int) $r->executeRaw(['ZADD', $key, 'NX', (string) $expiresAt, $jti]) === 1;
                }
                return (bool) $r->zAdd($key, ['nx' => true], $expiresAt, $jti);
            }

            return $r->zAdd($key, ['nx'], $expiresAt, $jti);
        });
    }

    public function has(string $jti): bool
    {
        return (bool) $this->guard(function ($r) use ($jti) {
            if ($this->cleanupProbability > 0 && mt_rand(1, 100) <= $this->cleanupProbability) {
                $r->zRemRangeByScore($this->prefix . 'set', 0, time());
            }
            return $r->zScore($this->prefix . 'set', $jti);
        });
    }

    public function remove(string $jti): bool
    {
        return (bool) $this->guard(fn ($r) => $r->zRem($this->prefix . 'set', $jti));
    }

    public function purge(): int
    {
        return (int) $this->guard(fn ($r) => $r->zRemRangeByScore($this->prefix . 'set', 0, time()));
    }

    public function flush(): int
    {
        $key = $this->prefix . 'set';

        return (int) $this->guard(function ($r) use ($key) {
            $count = (int) $r->zCard($key);
            $r->del($key);
            return $count;
        });
    }

    public function count(): int
    {
        return (int) $this->guard(fn ($r) => $r->zCard($this->prefix . 'set'));
    }
}
