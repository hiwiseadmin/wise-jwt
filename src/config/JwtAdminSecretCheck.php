<?php
declare(strict_types=1);

namespace wise\jwt\config;

use wise\support\config\CheckLevel;
use wise\support\config\CheckResult;
use wise\support\config\ConfigCheckInterface;

/**
 * wise-jwt Admin Guard 密钥检测（告警级）
 *
 * 当 guards.admin 未配置独立密钥（继承顶层 secret）或与顶层密钥相同时给出告警，
 * 提示生产环境配置 JWT_ADMIN_SECRET 以隔离后台与默认 Guard 的 HMAC 密钥。
 */
class JwtAdminSecretCheck implements ConfigCheckInterface
{
    public function __construct(
        private readonly \think\Config $config,
    ) {
    }

    public function id(): string
    {
        return 'wise-jwt:admin-secret';
    }

    public function package(): string
    {
        return 'wise-jwt';
    }

    public function level(): CheckLevel
    {
        return CheckLevel::WARNING;
    }

    public function check(): CheckResult
    {
        $guards = $this->config->get('wise-jwt.guards', []);
        if (!is_array($guards) || !isset($guards['admin']) || !is_array($guards['admin'])) {
            return CheckResult::ok();
        }

        $admin = $guards['admin'];
        $topSecret = trim((string) $this->config->get('wise-jwt.secret', ''));

        $hasOwnKey = false;
        foreach ([
            'secret', 'secret_base64', 'secret_file',
            'private_key', 'private_key_base64', 'private_key_file',
            'public_key', 'public_key_base64', 'public_key_file',
        ] as $key) {
            if (isset($admin[$key]) && is_string($admin[$key]) && trim($admin[$key]) !== '') {
                $hasOwnKey = true;
                break;
            }
        }
        if (!$hasOwnKey && !empty($admin['keys']) && is_array($admin['keys'])) {
            $hasOwnKey = true;
        }

        if (!$hasOwnKey) {
            if ($topSecret === '') {
                // 顶层密钥也未配置时由 JwtSecretCheck 报错，这里不重复告警
                return CheckResult::ok();
            }

            return CheckResult::fail(
                'admin guard 未配置独立密钥，正在继承顶层 secret',
                '建议在 .env 中设置 JWT_ADMIN_SECRET，使后台与默认 Guard 使用不同 HMAC 密钥'
            );
        }

        $adminSecret = trim((string) ($admin['secret'] ?? ''));
        if ($adminSecret !== '' && $topSecret !== '' && hash_equals($adminSecret, $topSecret)) {
            return CheckResult::fail(
                'admin guard 与默认 guard 使用了相同的 HMAC 密钥',
                '请为 JWT_ADMIN_SECRET 配置独立的随机密钥'
            );
        }

        return CheckResult::ok();
    }
}
