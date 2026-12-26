<?php
declare(strict_types=1);

namespace wise\jwt\command;

use think\console\Command;
use think\console\Input;
use think\console\Output;
use think\console\input\Option;
use wise\jwt\signer\KeyPairGenerator;

/**
 * 生成 JWT 密钥对
 *
 * 用法：
 *   php think wise:jwt:key:generate                     # 生成 HMAC 密钥
 *   php think wise:jwt:key:generate --type=rsa          # 生成 RSA 密钥对
 *   php think wise:jwt:key:generate --type=ec           # 生成 ECDSA 密钥对
 *   php think wise:jwt:key:generate --type=eddsa        # 生成 EdDSA 密钥对
 *
 * 退出码：0 成功；1 参数非法 / 环境不支持（缺扩展）/ 密钥生成或导出失败。
 */
class KeyGenerate extends Command
{
    protected function configure(): void
    {
        $this->setName('wise:jwt:key:generate')
            ->addOption('type', 't', Option::VALUE_REQUIRED, '密钥类型: hmac|rsa|ec|eddsa', 'hmac')
            ->addOption('bits', 'b', Option::VALUE_REQUIRED, '密钥长度（RSA:2048/4096, EC:256/384/521）', '2048')
            ->addOption('output', 'o', Option::VALUE_NONE, '输出 .env 格式（JWT_* 环境变量）')
            ->setDescription('生成 JWT 签名密钥')
            ->setHelp('生成 JWT 签名密钥，支持 HMAC/RSA/ECDSA/EdDSA');
    }

    protected function execute(Input $input, Output $output): int
    {
        $type = strtolower((string) $input->getOption('type'));
        $bits = (int) $input->getOption('bits');
        $envFormat = (bool) $input->getOption('output');

        try {
            switch ($type) {
                case 'hmac':
                    $this->generateHmac($output, $envFormat);
                    break;
                case 'rsa':
                    $this->generateRsa($output, $bits, $envFormat);
                    break;
                case 'ec':
                    $this->generateEc($output, $bits, $envFormat);
                    break;
                case 'eddsa':
                    $this->generateEdDsa($output, $envFormat);
                    break;
                default:
                    $output->error("不支持的密钥类型: {$type}，支持: hmac|rsa|ec|eddsa");
                    return 1;
            }
        } catch (\Throwable $e) {
            $output->error($e->getMessage());
            return 1;
        }

        return 0;
    }

    protected function generateHmac(Output $output, bool $envFormat): void
    {
        $key = KeyPairGenerator::hmac();
        $output->info("=== HMAC 密钥（HS256/HS384/HS512） ===");

        if ($envFormat) {
            $output->writeln("# 写入 .env");
            $output->writeln("JWT_SECRET={$key}");
        } else {
            $output->writeln("算法: HS256 / HS384 / HS512");
            $output->writeln("密钥: {$key}");
        }

        $output->writeln('');
        $output->comment("请将密钥保存到 .env 的 JWT_SECRET 或 config/wise-jwt.php 的 secret 字段（至少 32 字节）");
    }

    protected function generateRsa(Output $output, int $bits, bool $envFormat): void
    {
        $keyPair = KeyPairGenerator::rsa($bits);
        $privateKey = $keyPair['private'];
        $publicKey = $keyPair['public'];

        $privateKeyOneLine = str_replace(["\r\n", "\n"], "\\n", $privateKey);
        $publicKeyOneLine = str_replace(["\r\n", "\n"], "\\n", $publicKey);

        $output->info("=== RSA 密钥对（RS256/RS384/RS512） ===");

        if ($envFormat) {
            $output->writeln("# 写入 .env");
            $output->writeln("JWT_PRIVATE_KEY={$privateKeyOneLine}");
            $output->writeln("JWT_PUBLIC_KEY={$publicKeyOneLine}");
        } else {
            $output->writeln("算法: RS256 / RS384 / RS512");
            $output->writeln("===== 私钥 =====");
            $output->writeln($privateKey);
            $output->writeln("===== 公钥 =====");
            $output->writeln($publicKey);
        }

        $output->writeln('');
        $output->comment("请将密钥保存到 .env 的 JWT_PRIVATE_KEY/JWT_PUBLIC_KEY 或 config/wise-jwt.php 的 private_key/public_key 字段");
    }

    protected function generateEc(Output $output, int $bits, bool $envFormat): void
    {
        $curve = match ($bits) {
            256 => 'prime256v1',
            384 => 'secp384r1',
            521 => 'secp521r1',
            default => throw new \RuntimeException("EC 密钥长度仅支持 256/384/521，当前: {$bits}"),
        };
        $algHint = match ($bits) {
            256 => 'ES256',
            384 => 'ES384',
            default => 'ES512',
        };

        $keyPair = KeyPairGenerator::ec($curve);
        $privateKey = $keyPair['private'];
        $publicKey = $keyPair['public'];

        $privateKeyOneLine = str_replace(["\r\n", "\n"], "\\n", $privateKey);
        $publicKeyOneLine = str_replace(["\r\n", "\n"], "\\n", $publicKey);

        $output->info("=== ECDSA 密钥对（{$algHint} / {$curve}） ===");

        if ($envFormat) {
            $output->writeln("# 写入 .env");
            $output->writeln("JWT_PRIVATE_KEY={$privateKeyOneLine}");
            $output->writeln("JWT_PUBLIC_KEY={$publicKeyOneLine}");
        } else {
            $output->writeln("算法: {$algHint} ({$curve})");
            $output->writeln("===== 私钥 =====");
            $output->writeln($privateKey);
            $output->writeln("===== 公钥 =====");
            $output->writeln($publicKey);
        }

        $output->writeln('');
        $output->comment("请将密钥保存到 .env 的 JWT_PRIVATE_KEY/JWT_PUBLIC_KEY 或 config/wise-jwt.php 的 private_key/public_key 字段");
    }

    protected function generateEdDsa(Output $output, bool $envFormat): void
    {
        $keyPair = KeyPairGenerator::eddsa();
        $privateKey = $keyPair['private'];
        $publicKey = $keyPair['public'];

        $output->info("=== EdDSA 密钥对（Ed25519） ===");

        if ($envFormat) {
            $output->writeln("# 写入 .env");
            $output->writeln("JWT_PRIVATE_KEY={$privateKey}");
            $output->writeln("JWT_PUBLIC_KEY={$publicKey}");
        } else {
            $output->writeln("算法: EdDSA (Ed25519)");
            $output->writeln("私钥 (hex): {$privateKey}");
            $output->writeln("公钥 (hex): {$publicKey}");
        }

        $output->writeln('');
        $output->comment("请将密钥保存到 .env 的 JWT_PRIVATE_KEY/JWT_PUBLIC_KEY 或 config/wise-jwt.php 的 private_key/public_key 字段");
    }
}
