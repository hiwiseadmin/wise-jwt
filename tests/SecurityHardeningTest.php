<?php
declare(strict_types=1);

namespace wise\jwt\tests;

use PHPUnit\Framework\TestCase;
use think\Config as ThinkConfig;
use think\Request;
use think\Response;
use wise\jwt\Jwt;
use wise\jwt\JwtGuardManager;
use wise\jwt\blacklist\CacheBlacklist;
use wise\jwt\config\JwtAdminSecretCheck;
use wise\jwt\config\JwtSecretCheck;
use wise\jwt\exception\BlacklistedException;
use wise\jwt\exception\ErrorCode;
use wise\jwt\exception\JwtException;
use wise\jwt\exception\TokenExpiredException;
use wise\jwt\exception\TokenInvalidException;
use wise\jwt\fingerprint\FingerprintRule;
use wise\jwt\fingerprint\TokenFingerprinter;
use wise\jwt\middleware\JwtAuth;
use wise\jwt\signer\EdDSASigner;
use wise\jwt\signer\HS256Signer;
use wise\jwt\signer\KeyPairGenerator;
use wise\jwt\validator\AudienceRule;
use wise\jwt\validator\Validator;
use wise\support\context\RequestContext;

class SecurityHardeningTest extends TestCase
{
    protected function tearDown(): void
    {
        RequestContext::clear();
    }

    private function makeJwt(?CacheBlacklist $blacklist = null, array $overrides = []): Jwt
    {
        return new Jwt(
            algorithm: 'HS256',
            signer: new HS256Signer(str_repeat('s', 32)),
            validator: new Validator(0),
            blacklist: $blacklist,
            issuer: 'test-iss',
            ttl: 3600,
            refreshTtl: 1800,
            audience: null,
            refreshTokenTtl: 86400,
            refreshTokenRotation: true,
            refreshTokenFingerprint: false,
            fingerprinter: $overrides['fingerprinter'] ?? null,
            globalRevoke: $overrides['globalRevoke'] ?? false,
            versionFilePath: $overrides['versionFilePath'] ?? null,
            versionCorruptStrategy: $overrides['versionCorruptStrategy'] ?? 'zero',
            failOnPersistError: $overrides['failOnPersistError'] ?? false,
        );
    }

    private function response(string $data = 'ok', int $code = 200): Response
    {
        return new class($data, $code) extends Response {
            public function __construct($data = '', int $code = 200)
            {
                $this->init($data, $code);
            }
        };
    }

    private function authConfig(): array
    {
        return [
            'default'   => 'app',
            'algorithm' => 'HS256',
            'secret'    => str_repeat('s', 32),
            'issuer'    => 'iss',
            'ttl'       => 3600,
            'blacklist' => ['enable' => false],
            'guards' => [
                'app' => ['algorithm' => 'HS256', 'secret' => '', 'issuer' => 'iss', 'ttl' => 3600, 'blacklist' => ['enable' => false]],
            ],
        ];
    }


    public function testCacheBlacklistReserveIsExclusiveWithoutCacheAdd(): void
    {
        $bl = new CacheBlacklist('test:reserve:');
        $jti = 'jti-' . uniqid();

        $this->assertTrue($bl->reserve($jti, time() + 3600));
        $this->assertFalse($bl->reserve($jti, time() + 3600));
        $this->assertTrue($bl->has($jti));
        $this->assertSame(0, $bl->flush());
    }

    public function testRefreshAccessTokenWorksWithCacheBlacklist(): void
    {
        $bl = new CacheBlacklist('test:refresh:');
        $jwt = $this->makeJwt($bl);
        $pair = $jwt->issuePair('user-1');

        $newPair = $jwt->refreshAccessToken($pair->refreshToken);
        $this->assertNotSame($pair->refreshToken, $newPair->refreshToken);

        $this->expectException(BlacklistedException::class);
        $jwt->refreshAccessToken($pair->refreshToken);
    }


    public function testRevokeReturnsFalseWhenBlacklistDisabled(): void
    {
        $jwt = $this->makeJwt(null);
        $token = $jwt->issue('user-1');

        $this->assertFalse($jwt->revoke($token));
        $this->assertFalse($jwt->revokeRefreshToken($jwt->issuePair('user-1')->refreshToken));
        $this->assertNotNull($jwt->parse($token));
    }


    public function testParseRejectsRefreshTokenByDefault(): void
    {
        $jwt = $this->makeJwt();
        $pair = $jwt->issuePair('user-1');

        $this->assertIsArray($jwt->parse($pair->accessToken));
        $this->assertIsArray($jwt->parse($pair->refreshToken, true));
        $this->assertIsArray($jwt->parseAccessToken($pair->accessToken));
        $this->assertNull($jwt->tryParse($pair->refreshToken));
        $this->assertIsArray($jwt->tryParse($pair->refreshToken, true));

        $this->expectException(TokenInvalidException::class);
        $jwt->parse($pair->refreshToken);
    }

    public function testParseAccessTokenRejectsRefreshToken(): void
    {
        $jwt = $this->makeJwt();
        $pair = $jwt->issuePair('user-1');

        $this->expectException(TokenInvalidException::class);
        $jwt->parseAccessToken($pair->refreshToken);
    }

    public function testRefreshRejectsRefreshToken(): void
    {
        $jwt = $this->makeJwt();
        $pair = $jwt->issuePair('user-1');

        $this->expectException(TokenInvalidException::class);
        $jwt->refresh($pair->refreshToken);
    }


    public function testIssueStripsReservedClaims(): void
    {
        $jwt = $this->makeJwt();
        $token = $jwt->issue('user-1', [
            'role'    => 'admin',
            'typ'     => 'refresh',
            'fph'     => 'fake',
            'jwt_ver' => 99,
        ]);
        $payload = $jwt->decode($token);

        $this->assertSame('admin', $payload['role'] ?? null);
        $this->assertArrayNotHasKey('typ', $payload);
        $this->assertArrayNotHasKey('fph', $payload);
        $this->assertArrayNotHasKey('jwt_ver', $payload);
    }

    public function testBuilderInjectsAudienceAndCustomHeader(): void
    {
        $jwt = new Jwt(
            algorithm: 'HS256',
            signer: new HS256Signer(str_repeat('s', 32)),
            validator: (new Validator(0))->addRule(new AudienceRule('mobile')),
            issuer: 'test-iss',
            audience: 'mobile',
        );

        $token = $jwt->builder()->subject('user-1')->issue();
        $payload = $jwt->parse($token);
        $this->assertSame('mobile', $payload['aud'] ?? null);

        $token2 = $jwt->builder()
            ->subject('user-2')
            ->header('kid', 'custom-kid')
            ->header('alg', 'none')
            ->issue();
        $header = $jwt->decodeHeader($token2);
        $this->assertSame('custom-kid', $header['kid'] ?? null);
        $this->assertSame('HS256', $header['alg'] ?? null);
        $this->assertSame('JWT', $header['typ'] ?? null);
    }

    public function testBuilderRefreshTokenFingerprintSwitch(): void
    {
        $fp = new TokenFingerprinter(TokenFingerprinter::LEVEL_LOW);
        $jwt = $this->makeJwt(null, ['fingerprinter' => $fp]);

        $withFp = $jwt->builder()
            ->asRefreshToken()
            ->subject('user-1')
            ->refreshTokenFingerprint(true)
            ->issue();
        $this->assertArrayHasKey('fph', $jwt->decode($withFp));

        $withoutFp = $jwt->builder()
            ->asRefreshToken()
            ->subject('user-1')
            ->refreshTokenFingerprint(false)
            ->issue();
        $this->assertArrayNotHasKey('fph', $jwt->decode($withoutFp));
    }


    public function testGlobalRevokeUsesJwtVerAndPreservesHostVer(): void
    {
        $tmp = sys_get_temp_dir() . '/wise-jwt-test-' . bin2hex(random_bytes(4)) . '/';
        @mkdir($tmp, 0777, true);

        try {
            $jwt = $this->makeJwt(null, ['globalRevoke' => true, 'versionFilePath' => $tmp]);
            $token = $jwt->issue('user-1', ['ver' => 7]);
            $payload = $jwt->decode($token);

            $this->assertSame(0, $payload['jwt_ver'] ?? null);
            $this->assertSame(7, $payload['ver'] ?? null);
            $this->assertIsArray($jwt->parse($token));

            $jwt->revokeAllBySubject('user-1');

            try {
                $jwt->parse($token);
                $this->fail('旧令牌应被拒绝');
            } catch (TokenInvalidException) {
                $this->addToAssertionCount(1);
            }

            $newToken = $jwt->issue('user-1', ['ver' => 7]);
            $newPayload = $jwt->parse($newToken);
            $this->assertSame(1, $newPayload['jwt_ver'] ?? null);
            $this->assertSame(7, $newPayload['ver'] ?? null);
        } finally {
            foreach (glob($tmp . '*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($tmp);
        }
    }


    public function testFingerprinterDoesNotReuseStaleContextAfterClear(): void
    {
        RequestContext::clear();
        $fp = new TokenFingerprinter(TokenFingerprinter::LEVEL_MEDIUM);
        $fp->setContext(['ua' => 'Agent-A', 'ip' => '10.0.0.1']);
        $first = $fp->generate();

        RequestContext::clear();
        $second = $fp->generate();

        $this->assertNotSame($first, $second);
        $this->assertSame(hash('sha256', 'empty-context-MEDIUM'), $second);
    }

    public function testFingerprintRuleRejectsNonStringFph(): void
    {
        $rule = new FingerprintRule(new TokenFingerprinter(TokenFingerprinter::LEVEL_LOW), true);

        $this->expectException(TokenInvalidException::class);
        $rule->validate(['fph' => ['not-a-string']]);
    }


    public function testHmacSignerRejectsTooShortSecret(): void
    {
        $this->expectException(JwtException::class);
        new HS256Signer('short');
    }

    public function testKeyPairGeneratorRejectsWeakRsaBits(): void
    {
        $this->expectException(\RuntimeException::class);
        KeyPairGenerator::rsa(1024);
    }

    public function testSecretCheckStrengthAndGuardOnlyConfig(): void
    {
        $check = static function (array $config): \wise\support\config\CheckResult {
            $c = new ThinkConfig();
            $c->set($config, 'wise-jwt');
            return (new JwtSecretCheck($c))->check();
        };

        $this->assertTrue($check(['algorithm' => 'HS256', 'secret' => str_repeat('a', 64)])->passed);
        $this->assertFalse($check(['algorithm' => 'HS256', 'secret' => 'short'])->passed);
        $this->assertFalse($check(['algorithm' => 'HS256', 'secret' => 'please-change-me-in-production-32bytes!'])->passed);
        $this->assertFalse($check(['algorithm' => 'HS256', 'secret' => ''])->passed);
        $this->assertFalse($check(['algorithm' => 'HS256', 'secret_base64' => '!!!not-base64!!!'])->passed);

        $this->assertTrue($check([
            'algorithm' => 'HS256',
            'secret'    => '',
            'guards'    => ['admin' => ['secret' => str_repeat('b', 32)]],
        ])->passed);

        $this->assertFalse($check(['algorithm' => 'RS256'])->passed);

        $keys = KeyPairGenerator::ec();
        $this->assertTrue($check([
            'algorithm'   => 'ES256',
            'private_key' => $keys['private'],
            'public_key'  => $keys['public'],
        ])->passed);
        $this->assertFalse($check([
            'algorithm'   => 'ES256',
            'private_key' => 'invalid-pem',
            'public_key'  => $keys['public'],
        ])->passed);
        $this->assertFalse($check([
            'algorithm'           => 'ES256',
            'private_key_base64'  => '!!!not-base64!!!',
            'public_key'          => $keys['public'],
        ])->passed);
        $this->assertFalse($check([
            'algorithm'          => 'ES256',
            'private_key_file'   => sys_get_temp_dir() . '/wise-jwt-missing-' . uniqid() . '.pem',
            'public_key'         => $keys['public'],
        ])->passed);

        $this->assertTrue($check([
            'algorithm'   => 'EdDSA',
            'private_key' => bin2hex(random_bytes(64)),
            'public_key'  => bin2hex(random_bytes(32)),
        ])->passed);
    }

    public function testAdminSecretCheckWarnsOnInheritedOrDuplicateSecret(): void
    {
        $check = static function (array $config): \wise\support\config\CheckResult {
            $c = new ThinkConfig();
            $c->set($config, 'wise-jwt');
            return (new JwtAdminSecretCheck($c))->check();
        };

        $this->assertTrue($check(['secret' => str_repeat('a', 32)])->passed);
        $this->assertFalse($check([
            'secret' => str_repeat('a', 32),
            'guards' => ['admin' => ['secret' => '']],
        ])->passed);
        $this->assertTrue($check([
            'secret' => str_repeat('a', 32),
            'guards' => ['admin' => ['secret' => str_repeat('b', 32)]],
        ])->passed);
        $this->assertFalse($check([
            'secret' => str_repeat('a', 32),
            'guards' => ['admin' => ['secret' => str_repeat('a', 32)]],
        ])->passed);
        $this->assertTrue($check(['secret' => '', 'guards' => ['admin' => ['secret' => '']]])->passed);
    }


    public function testGuardManagerRefreshTokenTtlAndRotationConfig(): void
    {
        $base = [
            'default'   => 'app',
            'algorithm' => 'HS256',
            'secret'    => str_repeat('k', 32),
            'issuer'    => 'iss',
            'ttl'       => 3600,
            'refresh_ttl' => 1800,
            'refresh_token' => ['rotation' => true, 'ttl' => 120, 'fingerprint' => false],
            'blacklist' => ['enable' => false],
            'guards' => [
                'app' => [
                    'algorithm' => 'HS256',
                    'secret'    => '',
                    'issuer'    => 'iss',
                    'ttl'       => 3600,
                    'blacklist' => ['enable' => false],
                ],
                'admin' => [
                    'algorithm' => 'HS256',
                    'secret'    => str_repeat('m', 32),
                    'issuer'    => 'iss-admin',
                    'ttl'       => 3600,
                    'refresh_token_ttl' => 60,
                    'blacklist' => ['enable' => false],
                ],
            ],
        ];

        $manager = new JwtGuardManager($base);
        $appJwt = $manager->guard('app');
        $this->assertSame(120, $appJwt->getRefreshTokenTtl());
        $pair = $appJwt->issuePair('user-1');
        $rt = $appJwt->decode($pair->refreshToken);
        $this->assertSame(120, ($rt['exp'] ?? 0) - ($rt['iat'] ?? 0));

        $adminJwt = $manager->guard('admin');
        $this->assertSame(60, $adminJwt->getRefreshTokenTtl());

        $cfgNoRotation = $base;
        $cfgNoRotation['refresh_token']['rotation'] = false;
        $cfgNoRotation['blacklist'] = ['enable' => true, 'driver' => 'cache', 'prefix' => 'test:norot:'];
        $noRot = (new JwtGuardManager($cfgNoRotation))->guard('app');
        $p = $noRot->issuePair('user-2');
        $this->assertNotNull($noRot->refreshAccessToken($p->refreshToken));
        $this->assertNotNull($noRot->refreshAccessToken($p->refreshToken));

        $cfgLegacy = $base;
        $cfgLegacy['refresh_token']['enable'] = false;
        $cfgLegacy['blacklist'] = ['enable' => true, 'driver' => 'cache', 'prefix' => 'test:legacy:'];
        $legacy = (new JwtGuardManager($cfgLegacy))->guard('app');
        $p2 = $legacy->issuePair('user-3');
        $this->assertNotNull($legacy->refreshAccessToken($p2->refreshToken));
        $this->assertNotNull($legacy->refreshAccessToken($p2->refreshToken));
    }


    public function testGuardManagerGuardLevelFingerprint(): void
    {
        $config = [
            'default'   => 'app',
            'algorithm' => 'HS256',
            'secret'    => str_repeat('k', 32),
            'issuer'    => 'iss',
            'fingerprint' => ['enable' => false, 'level' => 'MEDIUM', 'strict' => false],
            'blacklist' => ['enable' => false],
            'guards' => [
                'app' => [
                    'algorithm' => 'HS256',
                    'secret'    => '',
                    'issuer'    => 'iss',
                    'fingerprint' => ['enable' => true, 'level' => 'LOW', 'strict' => false],
                    'blacklist' => ['enable' => false],
                ],
                'admin' => [
                    'algorithm' => 'HS256',
                    'secret'    => str_repeat('m', 32),
                    'issuer'    => 'iss-admin',
                    'blacklist' => ['enable' => false],
                ],
            ],
        ];

        $manager = new JwtGuardManager($config);
        $this->assertNotNull($manager->guard('app')->getFingerprinter());
        $this->assertNull($manager->guard('admin')->getFingerprinter());
    }

    public function testGuardManagerMultipleActiveKeysFallback(): void
    {
        $k1 = str_repeat('a', 32);
        $k2 = str_repeat('b', 32);
        $config = [
            'default'   => 'app',
            'algorithm' => 'HS256',
            'secret'    => $k1,
            'issuer'    => 'iss',
            'ttl'       => 3600,
            'blacklist' => ['enable' => false],
            'keys' => [
                ['kid' => 'k1', 'secret' => $k1, 'active' => true],
                ['kid' => 'k2', 'secret' => $k2, 'active' => true],
            ],
            'guards' => [
                'app' => [
                    'algorithm' => 'HS256',
                    'secret'    => '',
                    'issuer'    => 'iss',
                    'ttl'       => 3600,
                    'blacklist' => ['enable' => false],
                ],
            ],
        ];

        $manager = new JwtGuardManager($config);
        $guardJwt = $manager->guard('app');

        $signer2 = (new HS256Signer($k2))->setKid('k2');
        $token = (new Jwt('HS256', $signer2, new Validator(0), null, 'iss'))->issue('user-1');

        $payload = $guardJwt->parse($token);
        $this->assertSame('user-1', $payload['sub']);
    }


    public function testEdDsaPublicKeyNormalization(): void
    {
        $ref = new \ReflectionClass(EdDSASigner::class);
        $obj = $ref->newInstanceWithoutConstructor();
        $method = $ref->getMethod('normalizePublicKey');
        $method->setAccessible(true);

        $raw = str_repeat("\x01", 32);
        $this->assertSame($raw, $method->invoke($obj, $raw));
        $this->assertSame($raw, $method->invoke($obj, bin2hex($raw)));
        $this->assertSame($raw, $method->invoke($obj, base64_encode($raw)));

        $this->expectException(JwtException::class);
        $method->invoke($obj, 'short');
    }


    public function testJwtAuthThrottleStorePassedToRateLimiter(): void
    {
        $config = [
            'default'   => 'app',
            'algorithm' => 'HS256',
            'secret'    => str_repeat('s', 32),
            'issuer'    => 'iss',
            'ttl'       => 3600,
            'blacklist' => ['enable' => false],
            'guards' => [
                'app' => ['algorithm' => 'HS256', 'secret' => '', 'issuer' => 'iss', 'ttl' => 3600, 'blacklist' => ['enable' => false]],
            ],
            'throttle' => [
                'enable' => true,
                'max_attempts' => 3,
                'decay_seconds' => 30,
                'prefix' => 't:',
                'store' => 'custom_store',
            ],
        ];

        $auth = new JwtAuth(new JwtGuardManager($config), $config);
        $ref = new \ReflectionObject($auth);
        $prop = $ref->getProperty('rateLimiter');
        $prop->setAccessible(true);
        $limiter = $prop->getValue($auth);

        $storeProp = (new \ReflectionObject($limiter))->getProperty('store');
        $storeProp->setAccessible(true);
        $this->assertSame('custom_store', $storeProp->getValue($limiter));
    }

    public function testJwtAuthMiddlewareHandlesMissingValidAndRefreshTokens(): void
    {
        $config = [
            'default'   => 'app',
            'algorithm' => 'HS256',
            'secret'    => str_repeat('s', 32),
            'issuer'    => 'iss',
            'ttl'       => 3600,
            'blacklist' => ['enable' => false],
            'guards' => [
                'app' => ['algorithm' => 'HS256', 'secret' => '', 'issuer' => 'iss', 'ttl' => 3600, 'blacklist' => ['enable' => false]],
            ],
        ];
        $manager = new JwtGuardManager($config);
        $auth = new JwtAuth($manager, $config);

        $lastCtx = null;
        $auth->setErrorResponder(function (Request $request, array $ctx) use (&$lastCtx): Response {
            $lastCtx = $ctx;
            return $this->response('denied', 401);
        });
        $hookPayload = null;
        $auth->setAuthenticatedHook(function (Request $request, array $payload, string $token) use (&$hookPayload): void {
            $hookPayload = $payload;
        });

        $next = fn (Request $r): Response => $this->response('ok', 200);

        $res = $auth->handle(new Request(), $next);
        $this->assertSame(401, $res->getCode());
        $this->assertSame(ErrorCode::TOKEN_MISSING->value, $lastCtx['code'] ?? null);

        $token = $manager->guard('app')->issue('user-1', ['role' => 'admin']);
        $req = (new Request())->withHeader(['Authorization' => 'Bearer ' . $token]);
        $res = $auth->handle($req, $next);
        $this->assertSame(200, $res->getCode());
        $this->assertSame('user-1', $req->jwt_payload['sub'] ?? null);
        $this->assertSame('user-1', RequestContext::get('jwt_sub'));
        $this->assertSame('user-1', $hookPayload['sub'] ?? null);

        $pair = $manager->guard('app')->issuePair('user-1');
        $req2 = (new Request())->withHeader(['Authorization' => 'Bearer ' . $pair->refreshToken]);
        $res2 = $auth->handle($req2, $next);
        $this->assertSame(401, $res2->getCode());
        $this->assertSame(ErrorCode::TOKEN_INVALID->value, $lastCtx['code'] ?? null);
    }


    public function testJwtAuthConvertsUnexpectedParseExceptionToErrorResponse(): void
    {
        $jwt = new Jwt(
            algorithm: 'HS256',
            signer: new HS256Signer(str_repeat('s', 32)),
            validator: (new Validator(0))->addRule(new class implements \wise\jwt\validator\RuleInterface {
                public function validate(array $payload): void
                {
                    throw new \RuntimeException('rule boom');
                }
            }),
            issuer: 'iss',
        );

        $manager = new class($jwt) extends JwtGuardManager {
            public function __construct(private Jwt $jwt)
            {
                parent::__construct([]);
            }

            public function guard(?string $name = null): Jwt
            {
                return $this->jwt;
            }
        };

        $auth = new JwtAuth($manager, $this->authConfig());
        $ctx = null;
        $auth->setErrorResponder(function (Request $request, array $c) use (&$ctx): Response {
            $ctx = $c;
            return $this->response('denied', 401);
        });

        $token = $jwt->issue('user-1');
        $res = $auth->handle(
            (new Request())->withHeader(['Authorization' => 'Bearer ' . $token]),
            fn (Request $r): Response => $this->response('ok', 200)
        );

        $this->assertSame(401, $res->getCode());
        $this->assertSame(ErrorCode::JWT_ERROR->value, $ctx['code'] ?? null);
        $this->assertInstanceOf(\RuntimeException::class, $ctx['exception'] ?? null);
    }

    public function testJwtAuthHookExceptionRespectsFailClosedConfig(): void
    {
        $config = $this->authConfig();
        $manager = new JwtGuardManager($config);
        $token = $manager->guard('app')->issue('user-1');
        $next = fn (Request $r): Response => $this->response('ok', 200);

        $auth = new JwtAuth($manager, $config);
        $ctx = null;
        $auth->setErrorResponder(function (Request $request, array $c) use (&$ctx): Response {
            $ctx = $c;
            return $this->response('denied', 401);
        });
        $auth->setAuthenticatedHook(function (): void {
            throw new \RuntimeException('hook boom');
        });
        $res = $auth->handle((new Request())->withHeader(['Authorization' => 'Bearer ' . $token]), $next);
        $this->assertSame(401, $res->getCode());
        $this->assertSame(ErrorCode::JWT_ERROR->value, $ctx['code'] ?? null);

        $cfgOpen = $config;
        $cfgOpen['hook'] = ['fail_closed' => false];
        $authOpen = new JwtAuth($manager, $cfgOpen);
        $authOpen->setAuthenticatedHook(function (): void {
            throw new \RuntimeException('hook boom');
        });
        $resOpen = $authOpen->handle((new Request())->withHeader(['Authorization' => 'Bearer ' . $token]), $next);
        $this->assertSame(200, $resOpen->getCode());
    }

    public function testJwtAuthErrorResponderExceptionFallsBackToDefaultResponse(): void
    {
        $config = $this->authConfig();
        $auth = new JwtAuth(new JwtGuardManager($config), $config);
        $auth->setErrorResponder(function (): Response {
            throw new \RuntimeException('responder boom');
        });

        $res = $auth->handle(new Request(), fn (Request $r): Response => $this->response('ok', 200));
        $this->assertSame(401, $res->getCode());
    }

    public function testJwtAuthUserIdFromSubConfig(): void
    {
        $config = $this->authConfig();
        $manager = new JwtGuardManager($config);
        $token = $manager->guard('app')->issue('user-sub-1');
        $next = fn (Request $r): Response => $this->response('ok', 200);

        RequestContext::clear();
        $auth = new JwtAuth($manager, $config);
        $auth->handle((new Request())->withHeader(['Authorization' => 'Bearer ' . $token]), $next);
        $this->assertNull(RequestContext::get('user_id'));
        $this->assertSame('user-sub-1', RequestContext::get('jwt_sub'));

        RequestContext::clear();
        $cfg = $config;
        $cfg['context'] = ['user_id_from_sub' => true];
        $auth2 = new JwtAuth($manager, $cfg);
        $auth2->handle((new Request())->withHeader(['Authorization' => 'Bearer ' . $token]), $next);
        $this->assertSame('user-sub-1', RequestContext::get('user_id'));
    }


    public function testVersionPersistenceCorruptFileStrategies(): void
    {
        $tmp = sys_get_temp_dir() . '/wise-jwt-corrupt-' . bin2hex(random_bytes(4)) . '/';
        @mkdir($tmp, 0777, true);

        try {
            $subjectZero = 'corrupt-zero-' . uniqid();
            file_put_contents($tmp . 'test-iss_' . md5($subjectZero) . '.json', '{broken');
            $jwtZero = $this->makeJwt(null, ['globalRevoke' => true, 'versionFilePath' => $tmp]);
            $this->assertSame(0, $jwtZero->getVersion($subjectZero));

            $subjectReject = 'corrupt-reject-' . uniqid();
            file_put_contents($tmp . 'test-iss_' . md5($subjectReject) . '.json', '{"version":"not-a-number"}');
            $jwtReject = $this->makeJwt(null, [
                'globalRevoke' => true,
                'versionFilePath' => $tmp,
                'versionCorruptStrategy' => 'reject',
            ]);

            $this->expectException(JwtException::class);
            $jwtReject->getVersion($subjectReject);
        } finally {
            foreach (glob($tmp . '*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($tmp);
        }
    }

    public function testVersionPersistenceWriteFailurePolicy(): void
    {
        $tmp = sys_get_temp_dir() . '/wise-jwt-writefail-' . bin2hex(random_bytes(4)) . '/';
        @mkdir($tmp, 0777, true);
        $blocker = $tmp . 'blocked';
        file_put_contents($blocker, 'x');

        try {
            $badPath = $blocker . '/';
            $jwt = $this->makeJwt(null, ['globalRevoke' => true, 'versionFilePath' => $badPath]);
            $this->assertSame(1, $jwt->revokeAllBySubject('write-fail-' . uniqid()));

            $jwtStrict = $this->makeJwt(null, [
                'globalRevoke' => true,
                'versionFilePath' => $badPath,
                'failOnPersistError' => true,
            ]);

            $this->expectException(JwtException::class);
            $jwtStrict->revokeAllBySubject('write-fail-strict-' . uniqid());
        } finally {
            @unlink($blocker);
            @rmdir($tmp);
        }
    }

    public function testVersionFilePathSanitizesIssuerAndVersionMonotonic(): void
    {
        $tmp = sys_get_temp_dir() . '/wise-jwt-issuer-' . bin2hex(random_bytes(4)) . '/';
        @mkdir($tmp, 0777, true);

        try {
            $jwt = new Jwt(
                algorithm: 'HS256',
                signer: new HS256Signer(str_repeat('s', 32)),
                validator: new Validator(0),
                issuer: 'bad/issuer',
                globalRevoke: true,
                versionFilePath: $tmp,
            );
            $subject = 'issuer-sub-' . uniqid();

            $this->assertSame(1, $jwt->revokeAllBySubject($subject));
            $this->assertSame(2, $jwt->revokeAllBySubject($subject));

            $files = glob($tmp . '*.json') ?: [];
            $this->assertCount(1, $files);
            $this->assertStringContainsString('bad_issuer_', basename($files[0]));
        } finally {
            foreach (glob($tmp . '*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($tmp);
        }
    }


    public function testDatabaseBlacklistCleanupProbabilityConfig(): void
    {
        $base = [
            'default'   => 'app',
            'algorithm' => 'HS256',
            'secret'    => str_repeat('k', 32),
            'issuer'    => 'iss',
            'ttl'       => 3600,
            'blacklist' => [
                'enable' => true,
                'driver' => 'database',
                'prefix' => 'test:db:',
                'db_table' => 'jwt_blacklist',
            ],
            'guards' => [
                'app' => ['algorithm' => 'HS256', 'secret' => '', 'issuer' => 'iss', 'ttl' => 3600],
            ],
        ];

        $default = (new JwtGuardManager($base))->guard('app')->getBlacklist();
        $prop = (new \ReflectionObject($default))->getProperty('cleanupProbability');
        $prop->setAccessible(true);
        $this->assertSame(0, $prop->getValue($default));

        $withCleanup = $base;
        $withCleanup['blacklist']['cleanup_probability'] = 25;
        $bl = (new JwtGuardManager($withCleanup))->guard('app')->getBlacklist();
        $prop2 = (new \ReflectionObject($bl))->getProperty('cleanupProbability');
        $prop2->setAccessible(true);
        $this->assertSame(25, $prop2->getValue($bl));
    }

    public function testRedisBlacklistUnavailableThrowsJwtException(): void
    {
        $bl = new \wise\jwt\blacklist\RedisBlacklist('test:redis:');

        $this->expectException(JwtException::class);
        $bl->has('some-jti');
    }


    public function testGuardManagerGuardLevelValidationMerged(): void
    {
        $config = [
            'default'   => 'app',
            'algorithm' => 'HS256',
            'secret'    => str_repeat('s', 32),
            'issuer'    => 'iss',
            'ttl'       => 3600,
            'blacklist' => ['enable' => false],
            'validation' => ['check_expiration' => false],
            'guards' => [
                'app' => [
                    'algorithm'  => 'HS256',
                    'secret'     => '',
                    'issuer'     => 'iss',
                    'ttl'        => 3600,
                    'blacklist'  => ['enable' => false],
                    'validation' => ['check_expiration' => true],
                ],
            ],
        ];

        $jwt = (new JwtGuardManager($config))->guard('app');
        $expired = $jwt->issue('user-1', [], -10);

        $this->expectException(TokenExpiredException::class);
        $jwt->parse($expired);
    }
}
