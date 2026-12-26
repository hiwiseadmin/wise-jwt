# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [1.0.4] - 2026-12-26

### 安全修复
- 修复 `CacheBlacklist::reserve()` 调用 ThinkPHP 8 不存在的 `Cache::add()` 导致默认 Refresh Token 换票抛出 TypeError；Redis 驱动改用原生 `SET NX EX`，非 Redis 驱动降级为查后写并告警。
- `Jwt::parse()` / `tryParse()` 默认拒绝 Refresh Token，新增 `parseAccessToken()`；需要解析 Refresh Token 时显式传 `$allowRefresh = true`。
- 全局令牌版本声明由 `ver` 改为 `jwt_ver`，避免与宿主 `ver`（如 RBAC 权限版本）冲突。
- HMAC 签名器拒绝少于 16 字节的密钥，RSA 密钥生成拒绝少于 2048 位；`JwtSecretCheck` 校验密钥最小长度、占位值，并对 admin guard 继承/复用默认 guard 密钥给出告警。
- `TokenFingerprinter` 在 `RequestContext` 可用时只读请求级上下文，修复常驻运行时跨请求复用旧 UA/IP 指纹的问题。
- `EdDSASigner` 规范化 hex/base64 公钥为 32 字节 raw，修复 `wise:jwt:key:generate --type=eddsa` 生成的公钥无法验签的问题。

### 新增
- `BlacklistInterface::flush()`：Redis / Database 驱动支持全量清空，`wise:jwt:blacklist --flush` 改为真正清空（自定义驱动需实现新方法）。
- 新增配置：`blacklist.cleanup_probability`（默认 0）、`version_persistence.corrupt_strategy` / `fail_on_persist_error`、`hook.fail_closed`（默认 `true`）、`context.user_id_from_sub`（默认 `false`）。
- `wise:jwt:key:generate --bits` 支持 EC 256/384/521，`--output` 输出 `.env` 格式；`wise:jwt:blacklist --stats` 输出实际条目数。

### 变更
- `Jwt::revoke()` / `revokeRefreshToken()` 在黑名单未启用时返回 `false`；`refresh()` 检查旧令牌吊销结果，失败时中止续签。
- `Builder::issue()` 注入配置的 `audience`、传递自定义 header；`asRefreshToken()` 应用刷新令牌指纹开关。
- `refresh_token` 新增 `rotation` 配置，`refresh_token.ttl` 生效（guard 级 `refresh_token_ttl` 覆盖）；`JwtAuth` 限流器使用 `throttle.store` 配置。
- `JwtGuardManager` 支持 guard 级 `fingerprint` 配置、多个 active 密钥全部参与验签；`validation` 支持 guard 级覆盖合并；`SignerInterface` / `Validator` / `BlacklistInterface` 容器绑定改为委托默认 Guard 引擎。
- `wise:jwt:revoke --by-token` 对过期/已吊销令牌给出明确提示并返回 0。

### 修复
- `Jwt::parse()` 对非法 `jti`、黑名单/版本存储异常包装为 `JwtException`，避免穿透成 500；`FingerprintRule` 拒绝非字符串 `fph`；`Jwt::issue()` 禁止通过 `$claims` 注入保留声明 `typ` / `fph` / `jwt_ver`。
- `JwtAuth` 将提取器/解析/认证钩子/错误响应器抛出的非 `JwtException` 收敛为鉴权失败响应，认证钩子异常默认 fail-closed。
- `DatabaseBlacklist::has()` 默认不再在请求路径执行概率清理；`reserve()` 对非唯一键/存储异常抛 `JwtException`，`RedisBlacklist` 兼容 phpredis/Predis 并统一包装异常。
- 版本持久化增加文件锁串行递增、issuer 文件名清洗与写入失败策略；损坏文件记录 error 日志。

## [1.0.3] - 2026-11-25

### Fixed
- 修复黑名单表名未带前缀、RSA/EC JWK 转换失败、刷新令牌配置未生效、标准声明可被覆盖等问题。
- 非法 PEM 改抛 `JwtException`；`revokeByJti()` 对非法过期时间回退默认值并记录告警。

### Changed
- JWT 引擎支持按守卫选择密钥/issuer/audience，未登记的守卫回退默认引擎并记录告警。
- EdDSA 按标准写出 `EdDSA`；启用 aud 校验后缺失 `aud` 的令牌被拒绝。
- 黑名单表 `expires_at` / `create_time` 列类型调整，存量库需手工 ALTER。

## [1.0.1] - 2026-09-19

### Security
- Refresh Token 不得作为 Access Token；版本、过期声明缺失时 fail-closed；吊销结果不再假成功。
- Refresh Rotation 改为原子占位，消除并发重放窗口；默认令牌提取收紧为 bearer。

### Fixed
- 修正 ECDSA 原始签名长度、续签窗口、常驻运行时跨请求污染等问题。

### Changed
- `BlacklistInterface` 新增 `reserve()`，自定义驱动需实现。

## [1.0.0] - 2024-01-01

- Initial release

[1.0.1]: https://github.com/hiwiseadmin/wise-jwt/releases/tag/v1.0.1
[1.0.0]: https://github.com/hiwiseadmin/wise-jwt/releases/tag/v1.0.0

[1.0.3]: https://github.com/hiwiseadmin/wise-jwt/releases/tag/v1.0.3

[Unreleased]: https://github.com/hiwiseadmin/wise-jwt/compare/v1.0.4...HEAD
[1.0.4]: https://github.com/hiwiseadmin/wise-jwt/releases/tag/v1.0.4
