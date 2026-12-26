<?php
declare(strict_types=1);

namespace wise\jwt\tests;

use PHPUnit\Framework\TestCase;
use think\App;
use think\console\Command;
use think\console\Input;
use think\console\Output;
use wise\jwt\command\BlacklistManage;
use wise\jwt\command\Decode;
use wise\jwt\command\KeyGenerate;
use wise\jwt\command\Revoke;
use wise\jwt\Jwt;
use wise\jwt\JwtGuardManager;
use wise\jwt\signer\HS256Signer;
use wise\jwt\validator\Validator;

/**
 * CLI 命令回归测试（KeyGenerate / Decode / Revoke / BlacklistManage）
 */
class CommandTest extends TestCase
{
    private function makeApp(): array
    {
        $config = [
            'default'   => 'app',
            'algorithm' => 'HS256',
            'secret'    => str_repeat('s', 32),
            'issuer'    => 'iss',
            'ttl'       => 3600,
            'blacklist' => [
                'enable' => true,
                'driver' => 'cache',
                'prefix' => 'cmd:test:' . uniqid() . ':',
            ],
            'guards' => [
                'app' => [
                    'algorithm' => 'HS256',
                    'secret'    => '',
                    'issuer'    => 'iss',
                    'ttl'       => 3600,
                ],
            ],
        ];

        $manager = new JwtGuardManager($config);
        $jwt = $manager->guard();

        $app = new App();
        $app->instance(JwtGuardManager::class, $manager);
        $app->instance(Jwt::class, $jwt);

        return [$app, $manager, $jwt];
    }

    /**
     * @return array{0:int,1:string}
     */
    private function runCommand(Command $command, array $argv, App $app): array
    {
        $command->setApp($app);
        $input = new Input($argv);
        $output = new Output('buffer');

        $code = $command->run($input, $output);

        return [$code, (string) $output->fetch()];
    }

    public function testKeyGenerateCommands(): void
    {
        [$app] = $this->makeApp();

        [$code, $out] = $this->runCommand(new KeyGenerate(), ['--type=hmac', '--output'], $app);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('JWT_SECRET=', $out);
        $this->assertStringNotContainsString('JWT_ALGORITHM', $out);

        [$code, $out] = $this->runCommand(new KeyGenerate(), ['--type=rsa', '--bits=1024'], $app);
        $this->assertSame(1, $code);
        $this->assertStringContainsString('不能小于 2048', $out);

        [$code, $out] = $this->runCommand(new KeyGenerate(), ['--type=ec', '--bits=384'], $app);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('ES384', $out);

        [$code, $out] = $this->runCommand(new KeyGenerate(), ['--type=unknown'], $app);
        $this->assertSame(1, $code);
        $this->assertStringContainsString('不支持的密钥类型', $out);
    }

    public function testDecodeCommandJson(): void
    {
        [$app, , $jwt] = $this->makeApp();
        $token = $jwt->issue('user-1', ['role' => 'admin']);

        [$code, $out] = $this->runCommand(new Decode(), [$token, '--json'], $app);
        $this->assertSame(0, $code);

        $data = json_decode(trim($out), true);
        $this->assertIsArray($data);
        $this->assertTrue($data['ok'] ?? false);
        $this->assertFalse($data['verified'] ?? true);
        $this->assertSame('user-1', $data['payload']['sub'] ?? null);

        [$code, $out] = $this->runCommand(new Decode(), ['not-a-jwt'], $app);
        $this->assertSame(1, $code);
        $this->assertStringContainsString('无法解码', $out);
    }

    public function testRevokeCommandByTokenAndJti(): void
    {
        [$app, , $jwt] = $this->makeApp();
        $token = $jwt->issue('user-1');
        $jti = (string) ($jwt->decode($token)['jti'] ?? '');

        [$code, $out] = $this->runCommand(new Revoke(), [$token, '--by-token'], $app);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('令牌已吊销', $out);
        $this->assertNull($jwt->tryParse($token));

        [$code, $out] = $this->runCommand(new Revoke(), [$token, '--by-token'], $app);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('已在黑名单中', $out);

        $expired = $jwt->issue('user-2', [], -10);
        [$code, $out] = $this->runCommand(new Revoke(), [$expired, '--by-token'], $app);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('已过期', $out);

        [$code, $out] = $this->runCommand(new Revoke(), ['not-a-token', '--by-token'], $app);
        $this->assertSame(1, $code);
        $this->assertStringContainsString('格式无效', $out);

        $token2 = $jwt->issue('user-3');
        $jti2 = (string) ($jwt->decode($token2)['jti'] ?? '');
        [$code, $out] = $this->runCommand(new Revoke(), [$jti2], $app);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('已加入黑名单', $out);

        [$code, $out] = $this->runCommand(new Revoke(), [$jti2], $app);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('已在黑名单中', $out);

        $this->assertNotSame('', $jti);
    }

    public function testBlacklistManageCommands(): void
    {
        [$app] = $this->makeApp();

        [$code, $out] = $this->runCommand(new BlacklistManage(), ['--flush'], $app);
        $this->assertSame(1, $code);
        $this->assertStringContainsString('不支持 flush', $out);

        [$code, $out] = $this->runCommand(new BlacklistManage(), ['--clear'], $app);
        $this->assertSame(1, $code);
        $this->assertStringContainsString('不支持批量清理', $out);

        [$code, $out] = $this->runCommand(new BlacklistManage(), ['--stats'], $app);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('Guard: app', $out);
        $this->assertStringContainsString('cache 驱动', $out);

        [$code, $out] = $this->runCommand(new BlacklistManage(), [], $app);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('JWT 黑名单管理', $out);
    }
}
