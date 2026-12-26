<?php
declare(strict_types=1);

namespace wise\jwt\blacklist;

use think\facade\Db;
use wise\jwt\exception\JwtException;
use wise\support\context\ContextualLogger;
use Exception;

/**
 * 数据库黑名单驱动 — 持久化黑名单
 *
 * 使用逻辑表名 `jwt_blacklist`（物理表名由数据库前缀决定，通过 Db::name() 访问），
 * 表结构由包内迁移创建：`jti`（唯一）、`expires_at`（Unix 秒时间戳）、`create_time`。
 */
class DatabaseBlacklist extends AbstractBlacklist
{
    protected string $table;

    /** 惰性清理触发概率（百分比，0-100）；默认 0 避免在请求路径执行 DELETE */
    protected int $cleanupProbability = 0;

    public function __construct(string $prefix = 'jwt:blacklist:', string $table = 'jwt_blacklist')
    {
        parent::__construct($prefix);
        $this->table = $table;
    }

    /**
     * 设置惰性清理概率（0=禁用；建议由 CLI --clear/定时任务清理）
     */
    public function setCleanupProbability(int $probability): self
    {
        $this->cleanupProbability = max(0, min(100, $probability));
        return $this;
    }

    /**
     * @param string $table 自定义表名
     * @internal 请通过配置 blacklist.db_table 指定表名
     */
    public function setTable(string $table): self
    {
        $this->table = $table;
        return $this;
    }

    public function add(string $jti, int $expiresAt): bool
    {
        try {
            Db::name($this->table)->insert([
                'jti'        => $jti,
                'expires_at' => $expiresAt,
                'create_time' => date('Y-m-d H:i:s'),
            ]);
            return true;
        } catch (\think\db\exception\PDOException $e) {
            $pdoInfo = $e->getData()['PDO Error Info'] ?? [];
            if (($pdoInfo['SQLSTATE'] ?? '') === '23000') {
                try {
                    Db::name($this->table)
                        ->where('jti', $jti)
                        ->update([
                            'expires_at' => $expiresAt,
                            'create_time' => date('Y-m-d H:i:s'),
                        ]);
                    return true;
                } catch (Exception $updateEx) {
                    ContextualLogger::warning('[JWT] DatabaseBlacklist update failed', [
                        'jti' => $jti, 'error' => $updateEx->getMessage(),
                    ]);
                    return false;
                }
            }

            ContextualLogger::error('[JWT] DatabaseBlacklist insert failed', [
                'jti' => $jti, 'error' => $e->getMessage(),
            ]);
            return false;
        } catch (Exception $e) {
            ContextualLogger::error('[JWT] DatabaseBlacklist unexpected error', [
                'jti' => $jti, 'error' => $e->getMessage(),
            ]);
            return false;
        }
    }

    public function reserve(string $jti, int $expiresAt): bool
    {
        try {
            Db::name($this->table)->insert([
                'jti'         => $jti,
                'expires_at'  => $expiresAt,
                'create_time' => date('Y-m-d H:i:s'),
            ]);
            return true;
        } catch (\think\db\exception\PDOException $e) {
            $pdoInfo = $e->getData()['PDO Error Info'] ?? [];
            if (($pdoInfo['SQLSTATE'] ?? '') === '23000') {
                return false;
            }
            ContextualLogger::error('[JWT] DatabaseBlacklist reserve failed', [
                'jti' => $jti, 'error' => $e->getMessage(),
            ]);
            throw new JwtException('黑名单存储不可用');
        } catch (\Throwable $e) {
            ContextualLogger::error('[JWT] DatabaseBlacklist reserve unexpected error', [
                'jti' => $jti, 'error' => $e->getMessage(),
            ]);
            throw new JwtException('黑名单存储不可用');
        }
    }

    public function has(string $jti): bool
    {
        if ($this->cleanupProbability > 0 && mt_rand(1, 100) <= $this->cleanupProbability) {
            $this->cleanExpired();
        }

        $row = Db::name($this->table)
            ->where('jti', $jti)
            ->find();

        return $row !== null;
    }

    public function remove(string $jti): bool
    {
        $affected = Db::name($this->table)
            ->where('jti', $jti)
            ->delete();

        return $affected > 0;
    }

    public function purge(): int
    {
        return Db::name($this->table)
            ->where('expires_at', '<', time())
            ->delete();
    }

    public function flush(): int
    {
        return (int) Db::name($this->table)
            ->where('expires_at', '>=', 0)
            ->delete();
    }

    public function count(): int
    {
        return (int) Db::name($this->table)->count();
    }

    /**
     * 清理过期条目（由 has() 按 cleanupProbability 概率调用，或由 CLI --clear 触发）
     */
    protected function cleanExpired(): void
    {
        Db::name($this->table)
            ->where('expires_at', '<', time())
            ->delete();
    }
}
