<?php
declare(strict_types=1);

namespace wise\jwt\config;

use wise\support\config\CheckLevel;
use wise\support\config\CheckResult;
use wise\support\config\ConfigCheckInterface;

/**
 * wise-jwt 密钥配置检测
 *
 * 检测 HS/RS/ES/EdDSA 算法的密钥是否配置且强度合规（支持 direct / base64 / file 三种形式）。
 * 同时兼容“仅在 guards.* 中配置密钥”的场景。
 */
class JwtSecretCheck implements ConfigCheckInterface
{
    /** HMAC 密钥最小推荐长度（字节） */
    private const MIN_HMAC_BYTES = 32;

    /** 常见占位/示例密钥特征 */
    private const PLACEHOLDER_PATTERN = '/please[-_ ]?change|change[-_ ]?me|changeme|your[-_ ]?secret|default[-_ ]?secret|^secret$|^123456/i';

    public function __construct(
        private readonly \think\Config $config,
    ) {
    }

    public function id(): string
    {
        return 'wise-jwt:secret';
    }

    public function package(): string
    {
        return 'wise-jwt';
    }

    public function level(): CheckLevel
    {
        return CheckLevel::ERROR;
    }

    public function check(): CheckResult
    {
        $algorithm = strtoupper((string) $this->config->get('wise-jwt.algorithm', 'HS256'));

        if (str_starts_with($algorithm, 'HS')) {
            return $this->checkHmacSecret();
        }

        return $this->checkAsymmetricKeys($algorithm);
    }

    private function checkHmacSecret(): CheckResult
    {
        $candidates = [];

        $top = $this->readHmacSource([
            'secret'        => (string) $this->config->get('wise-jwt.secret', ''),
            'secret_base64' => (string) $this->config->get('wise-jwt.secret_base64', ''),
            'secret_file'   => (string) $this->config->get('wise-jwt.secret_file', ''),
        ], 'JWT_SECRET');
        if ($top !== null) {
            $candidates[] = $top;
        }

        // 兼容仅配置 guards.* 密钥（顶层 secret 留空）的用法
        $guards = $this->config->get('wise-jwt.guards', []);
        if (is_array($guards)) {
            foreach ($guards as $name => $guard) {
                if (!is_array($guard)) {
                    continue;
                }
                $g = $this->readHmacSource([
                    'secret'        => (string) ($guard['secret'] ?? ''),
                    'secret_base64' => (string) ($guard['secret_base64'] ?? ''),
                    'secret_file'   => (string) ($guard['secret_file'] ?? ''),
                ], "guards.{$name}.secret");
                if ($g !== null) {
                    $candidates[] = $g;
                }

                foreach ((array) ($guard['keys'] ?? []) as $i => $key) {
                    if (!is_array($key)) {
                        continue;
                    }
                    $k = $this->readHmacSource([
                        'secret'        => (string) ($key['secret'] ?? ''),
                        'secret_base64' => (string) ($key['secret_base64'] ?? ''),
                        'secret_file'   => (string) ($key['secret_file'] ?? ''),
                    ], "guards.{$name}.keys[{$i}].secret");
                    if ($k !== null) {
                        $candidates[] = $k;
                    }
                }
            }
        }

        if ($candidates === []) {
            return CheckResult::fail(
                'HS 算法密钥未配置',
                '请在 .env 中设置 JWT_SECRET（至少 32 字节）或 JWT_SECRET_BASE64 / JWT_SECRET_FILE'
            );
        }

        foreach ($candidates as $candidate) {
            $failure = $this->validateHmacMaterial($candidate);
            if ($failure !== null) {
                return $failure;
            }
        }

        return CheckResult::ok();
    }

    private function checkAsymmetricKeys(string $algorithm): CheckResult
    {
        $pairs = [];

        $topConfig = $this->config->get('wise-jwt', []);
        if (is_array($topConfig)) {
            $pair = $this->readAsymmetricPair($topConfig, 'JWT_PRIVATE_KEY/JWT_PUBLIC_KEY');
            if ($pair !== null) {
                $pairs[] = $pair;
            }
        }

        $guards = $this->config->get('wise-jwt.guards', []);
        if (is_array($guards)) {
            foreach ($guards as $name => $guard) {
                if (!is_array($guard)) {
                    continue;
                }
                $pair = $this->readAsymmetricPair($guard, "guards.{$name}.private_key/public_key");
                if ($pair !== null) {
                    $pairs[] = $pair;
                }
            }
        }

        if ($pairs === []) {
            return CheckResult::fail(
                '非对称算法私钥未配置',
                '请在 .env 中设置 JWT_PRIVATE_KEY / JWT_PRIVATE_KEY_BASE64 / JWT_PRIVATE_KEY_FILE'
            );
        }

        // 任一完整且可解析的密钥对可用即通过；全部失败时返回首个错误
        $firstError = CheckResult::fail('非对称算法密钥未配置', '请配置 private_key 与 public_key');
        foreach ($pairs as $pair) {
            $private = $pair['private'];
            $public = $pair['public'];

            if ($private === null) {
                $error = CheckResult::fail(
                    '非对称算法私钥未配置',
                    "请在 .env 中设置 JWT_PRIVATE_KEY / JWT_PRIVATE_KEY_BASE64 / JWT_PRIVATE_KEY_FILE（当前配置：{$pair['label']}）"
                );
            } elseif ($public === null) {
                $error = CheckResult::fail(
                    '非对称算法公钥未配置',
                    "请在 .env 中设置 JWT_PUBLIC_KEY / JWT_PUBLIC_KEY_BASE64 / JWT_PUBLIC_KEY_FILE（当前配置：{$pair['label']}）"
                );
            } else {
                $error = $this->validateAsymmetricMaterial($private, $algorithm)
                    ?? $this->validateAsymmetricMaterial($public, $algorithm);
            }

            if ($error === null) {
                return CheckResult::ok();
            }

            if ($firstError->message === '非对称算法密钥未配置') {
                $firstError = $error;
            }
        }

        return $firstError;
    }

    /**
     * 读取一组非对称密钥来源（private_key 系列与 public_key 系列字段）
     *
     * @return array{private:?array,public:?array,label:string}|null
     */
    private function readAsymmetricPair(array $cfg, string $label): ?array
    {
        $private = $this->readAsymmetricSource([
            'key'        => $cfg['private_key'] ?? '',
            'key_base64' => $cfg['private_key_base64'] ?? '',
            'key_file'   => $cfg['private_key_file'] ?? '',
        ], "{$label} 私钥");

        $public = $this->readAsymmetricSource([
            'key'        => $cfg['public_key'] ?? '',
            'key_base64' => $cfg['public_key_base64'] ?? '',
            'key_file'   => $cfg['public_key_file'] ?? '',
        ], "{$label} 公钥");

        if ($private === null && $public === null) {
            return null;
        }

        return ['private' => $private, 'public' => $public, 'label' => $label];
    }

    /**
     * @param array{key:mixed,key_base64:mixed,key_file:mixed} $src
     * @return array{label:string,value:string,invalid:?string}|null
     */
    private function readAsymmetricSource(array $src, string $label): ?array
    {
        $direct = trim((string) $src['key']);
        if ($direct !== '') {
            return ['label' => $label, 'value' => $direct, 'invalid' => null];
        }

        $base64 = trim((string) $src['key_base64']);
        if ($base64 !== '') {
            $decoded = base64_decode($base64, true);
            return [
                'label'   => $label,
                'value'   => $decoded === false ? '' : $decoded,
                'invalid' => $decoded === false ? 'base64' : null,
            ];
        }

        $file = trim((string) $src['key_file']);
        if ($file !== '') {
            if (!is_file($file) || !is_readable($file)) {
                return ['label' => $label, 'value' => '', 'invalid' => 'file'];
            }
            $content = trim((string) file_get_contents($file));
            if ($content === '') {
                return ['label' => $label, 'value' => '', 'invalid' => 'empty'];
            }
            return ['label' => $label, 'value' => $content, 'invalid' => null];
        }

        return null;
    }

    /**
     * @param array{label:string,value:string,invalid:?string} $material
     */
    private function validateAsymmetricMaterial(array $material, string $algorithm): ?CheckResult
    {
        $label = $material['label'];

        if ($material['invalid'] === 'base64') {
            return CheckResult::fail("{$label} 的 Base64 解码失败", '请确认 *_base64 为合法 Base64');
        }
        if ($material['invalid'] === 'file') {
            return CheckResult::fail("{$label} 的密钥文件不存在或不可读", '请检查 *_file 路径与权限');
        }
        if ($material['invalid'] === 'empty' || $material['value'] === '') {
            return CheckResult::fail("{$label} 内容为空", '请重新配置密钥');
        }

        // RS/ES 为 PEM 格式，额外用 openssl 解析校验；EdDSA 为 raw/hex/base64，不走 PEM 解析
        if (function_exists('openssl_pkey_get_private') && !str_starts_with(strtoupper($algorithm), 'EDDSA')) {
            $isPrivate = str_contains($label, '私钥');
            $key = $isPrivate
                ? @openssl_pkey_get_private($material['value'])
                : @openssl_pkey_get_public($material['value']);
            if ($key === false) {
                return CheckResult::fail(
                    "{$label} 无法解析为合法 PEM 密钥",
                    '请运行 php think wise:jwt:key:generate 重新生成密钥'
                );
            }
        }

        return null;
    }

    /**
     * 读取单个 HMAC 密钥来源（direct > base64 > file，与 SignerFactory 优先级一致）
     *
     * @param array{secret:string,secret_base64:string,secret_file:string} $src
     * @return array{label:string,bytes:string,invalid:?string}|null
     */
    private function readHmacSource(array $src, string $label): ?array
    {
        $secret = trim($src['secret']);
        if ($secret !== '') {
            return ['label' => $label, 'bytes' => $secret, 'invalid' => null];
        }

        $base64 = trim($src['secret_base64']);
        if ($base64 !== '') {
            $decoded = base64_decode($base64, true);
            return [
                'label'   => $label,
                'bytes'   => $decoded === false ? '' : $decoded,
                'invalid' => $decoded === false ? 'base64' : null,
            ];
        }

        $file = trim($src['secret_file']);
        if ($file !== '') {
            if (!is_file($file) || !is_readable($file)) {
                return ['label' => $label, 'bytes' => '', 'invalid' => 'file'];
            }
            $content = trim((string) file_get_contents($file));
            return ['label' => $label, 'bytes' => $content, 'invalid' => null];
        }

        return null;
    }

    /**
     * @param array{label:string,bytes:string,invalid:?string} $candidate
     */
    private function validateHmacMaterial(array $candidate): ?CheckResult
    {
        $label = $candidate['label'];

        if ($candidate['invalid'] === 'base64') {
            return CheckResult::fail("{$label} 的 Base64 解码失败", '请确认 secret_base64 为合法 Base64');
        }
        if ($candidate['invalid'] === 'file') {
            return CheckResult::fail("{$label} 的密钥文件不存在或不可读", '请检查 secret_file 路径与权限');
        }

        $length = strlen($candidate['bytes']);
        if ($length < self::MIN_HMAC_BYTES) {
            return CheckResult::fail(
                "{$label} 长度不足（当前 {$length} 字节，至少需要 " . self::MIN_HMAC_BYTES . ' 字节）',
                '请运行 php think wise:jwt:key:generate 生成足够强度的密钥（建议 32 字节 / 64 位十六进制）'
            );
        }

        if (preg_match(self::PLACEHOLDER_PATTERN, $candidate['bytes']) === 1) {
            return CheckResult::fail(
                "{$label} 仍为示例/占位密钥，存在被伪造令牌的风险",
                '请运行 php think wise:jwt:key:generate 生成随机密钥并写入 .env'
            );
        }

        return null;
    }
}
