<?php
declare(strict_types=1);

namespace think\facade;

/**
 * Cache 门面桩 — 基于内存数组的简易缓存
 *
 * 与真实 ThinkPHP 8 的 think\Cache / 缓存驱动保持同名 API：
 * 仅提供 set / get / has / delete / inc / clear（不提供真实框架不存在的 add()，
 * 避免测试通过桩掩盖真实运行时 API 缺失问题）。
 */
class Cache
{
    private static array $store = [];
    private static array $expires = [];

    public static function set(string $key, mixed $value, mixed $ttl = null): bool
    {
        self::$store[$key] = $value;

        if ($ttl !== null && $ttl > 0) {
            self::$expires[$key] = time() + (int) $ttl;
        } else {
            unset(self::$expires[$key]);
        }

        return true;
    }

    public static function has(string $key): bool
    {
        if (!isset(self::$store[$key])) {
            return false;
        }

        if (isset(self::$expires[$key]) && time() > self::$expires[$key]) {
            unset(self::$store[$key], self::$expires[$key]);
            return false;
        }

        return true;
    }

    public static function delete(string $key): bool
    {
        unset(self::$store[$key], self::$expires[$key]);
        return true;
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        if (!self::has($key)) {
            return $default;
        }
        return self::$store[$key];
    }

    public static function inc(string $key, int $step = 1): int
    {
        $value = (int) self::get($key, 0) + $step;
        self::set($key, $value);
        return $value;
    }

    public static function clear(): void
    {
        self::$store = [];
        self::$expires = [];
    }
}
