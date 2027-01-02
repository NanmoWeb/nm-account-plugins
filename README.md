# NM Account Plugins

NM Account 的**插件集合**仓库：包含插件 SDK 契约与四个官方插件实现。
宿主程序（核心仓库）只负责账户、会话与插件装载，业务能力全部由这里的插件提供。

- 宿主仓库：<https://github.com/NanmoWeb/nm-account>
- 相邻仓库：Halo 注册门禁插件 <https://github.com/NanmoWeb/halo-plugin-oauth-register>

## 模块

| 目录 | artifactId | 版本 | 说明 |
|---|---|---|---|
| `sdk/` | `nm-plugin-api` | 1.0.0-SNAPSHOT | 纯契约：`Plugin` / `PluginContext` / 扩展点 / `SecretCipher` |
| `oauth/` | `nm-plugin-oauth` | **1.3.0** | OAuth 2.0 授权服务器：授权码 + **PKCE** + **OIDC** + 管理端客户端管理接口 |
| `register/` | `nm-plugin-register` | **1.8.0** | 注册实现：学籍号**后六位** / 借书证号校验、派生 8 位学号、查重、账号创建；证件号错误统一提示 |
| `captcha/` | `nm-plugin-captcha` | **2.2.0** | 人机验证守卫：Turnstile / Cap 双提供商（Boot 4 / Jackson 3） |
| `pilot/` | `nm-plugin-pilot` | **2.0.0** | 外校试点：多校名额 + 一次性邀请码注册 + 负责人自助面板 + 管理端建校/发码/作废 |

## 构建

```bash
mvn -DskipTests package
# 产物
#   oauth/target/nm-plugin-oauth-1.3.0.jar
#   register/target/nm-plugin-register-1.8.0.jar
#   captcha/target/nm-plugin-captcha-2.2.0.jar
#   pilot/target/nm-plugin-pilot-2.0.0.jar
```

部署：把上述四个 jar 放进宿主的 `plugins/` 目录并重启（宿主用
`URLClassLoader` + `ServiceLoader` 装载，不重启不生效）。

> 插件 id 一览：`oauth-server` / `register` / `captcha` / `pilot`（旧版 `turnstile` 已改名，
> 配置文件 `plugins.turnstile.*` 若存在需改成 `plugins.captcha.*`）。

## 关于 `sdk/`

`sdk/` 是宿主仓库 `nm-account-plugin-api` 的**同源副本**，目的是让本仓库能独立构建
（私有仓库之间不做跨仓库构件依赖，避免引入 GitHub Packages 的鉴权与网络耦合）。

修改契约的正确姿势：

1. 先在 **宿主仓库** 改 `nm-account-plugin-api`（它是契约的唯一权威来源）；
2. 回到本仓库执行同步脚本：

   ```bash
   ./scripts/sync-sdk.sh ../nm-account
   ```

3. 检查 `git diff sdk/` 后一并提交。

> 两份代码若不一致，运行时插件与宿主可能因方法签名不符抛
> `AbstractMethodError`/`NoSuchMethodError`。CI 会在构建前提示 `sdk/` 与插件是否匹配。

## OAuth 插件 v1.1.0 变更

## 人机验证插件 v2.2.0（原 turnstile）

- 构建基线升级到 **Spring Boot 4.2.1 / Spring Framework 7.1**，JSON 解析从 Jackson 2 迁到 **Jackson 3**
  （`tools.jackson.*` / `JsonMapper`），宿主不再需要为旧插件保留 Jackson 2 兼容依赖。

- id/名称：`captcha` / 人机验证；`RegistrationGuard` 在注册前校验 token
- 提供商：`turnstile`（Cloudflare）或 `cap`（自托管，只引核心库 + wasm）
- 公开接口：`GET /api/captcha/config`；旧 `GET /api/turnstile/sitekey` 保留兼容
- 配置键见宿主仓库 `DEPLOY.md` 第二十七章

## OAuth 插件 v1.3.0

- 授权确认页接入宿主主题接口（`/theme.js`）：CSS 变量全部映射 `--nm-*` token，
  右上角增加主题切换控件，随宿主主题（默认 / 南模绛红 / 深色）即时切换；默认主题下视觉保持不变。

## OAuth 插件 v1.2.0

- **PKCE（RFC 7636）**：支持 `S256` 与 `plain`；`client_type=public` 的客户端**强制** PKCE，
  令牌端点对公共客户端免 `client_secret`。
- **OIDC**：新增 `/.well-known/openid-configuration`、`/.well-known/jwks.json`；
  当 scope 含 `openid` 时令牌端点返回 RS256 签名的 `id_token`（含 `sub/iss/aud/exp/iat/nonce`）。
- **签名密钥**：RSA 2048 自动生成，私钥以 `SecretCipher`（AES-GCM）加密后存
  `oauth_signing_key` 表，随数据库备份保留，不受部署目录变化影响。
- 表结构变更见宿主仓库 `schema.sql`（幂等 `ADD COLUMN IF NOT EXISTS`）。

## CI

`.github/workflows/ci.yml`：JDK 17 + Maven 构建全部模块，上传插件 jar。

## 外校试点插件 v2.0.0

- id / 名称：`pilot` / 外校试点
- 公开路由：
  - `GET  /api/pilot/info`：试点学校列表与剩余名额（不披露邀请码本身）
  - `POST /api/pilot/register`：凭一次性邀请码注册（核销 + 建号 + 发放查询码，事务）
- 负责人自助路由（需登录且为本校负责人，`is_rep` 或 `rep_username` 匹配）：
  - `GET    /api/pilot/rep`：本校名额、邀请码列表、成员名单
  - `POST   /api/pilot/rep/codes`：批量生成本校邀请码（受名额与邀请码池约束）
  - `DELETE /api/pilot/rep/codes/{code}`：作废本校未使用邀请码
- 管理端路由（管理员）：
  - `GET    /api/admin/pilot`：全部学校名额（含已发放/已用/未用/剩余）与邀请码
  - `POST   /api/admin/pilot/rep`：登记学校负责人（允许提前登记尚未注册的用户名）
  - `POST   /api/admin/pilot/schools`：新增学校并生成名额对应数量的初始邀请码
  - `PATCH  /api/admin/pilot/schools/{code}`：修改校名 / 名额 / 负责人
  - `POST   /api/admin/pilot/codes`：批量生成邀请码（`{schoolCode, count}`）
  - `DELETE /api/admin/pilot/codes/{code}`：作废未使用邀请码
- 邀请码格式：两位学校前缀 + `-` + 8 位大写字母或 `2-9`（如 `FF-XXXXXXXX`）；
  前缀存于 `nm_school.prefix`，历史学校缺前缀时从学校代码推断
- 名额口径：已发放邀请码总数不超过 `quota`；已使用数不超过 `quota`；作废未使用码后
  可重新生成；名额下调时不能低于已发放邀请码数或已使用数
- 配置：`plugins.pilot.max-per-minute`（单 IP 每分钟注册提交上限，默认 20）
- 依赖宿主的两个扩展点（由 `nm-account` 宿主提供）：
  - `SessionAuth`：解析会话、判断管理员
  - `AccountProvisioner`：用户名查重、建号（BCrypt 哈希）、发放 `NM-` 查询码
- 表结构（`nm_school` / `nm_invite_code` / `nm_user.school_id` / `is_rep`）仍由宿主
  `schema.sql` 统一初始化（v2.0.0 新增 `nm_school.prefix` 列）；卸载本插件只会关闭接口，
  不影响已有数据与其他插件。

## 新插件怎么写（准入清单）

后续新功能凡满足「可独立开关、可单独发布、与账户核心弱耦合」，优先做成插件放进本仓库：

1. **建模块**：`<name>/pom.xml`（parent 指向本仓库，依赖 `sdk/`），并登记到根 `pom.xml` 的 `<modules>`。
2. **声明 SPI**：`META-INF/services/com.nm.plugin.api.Plugin` 写实现类全名。
3. **只用 SDK 能力**：路由 `registerRoute`、配置 `getConfig`、注册守卫 `registerGuard`；
   会话与管理员判断取 `getExtension(SessionAuth.class)`，建号与查询码取
   `getExtension(AccountProvisioner.class)`。不解析 Cookie，不写密码哈希，不碰宿主的表。
4. **表结构**：新增表写进宿主 `schema.sql`（幂等），或在插件 `init` 内
   `CREATE TABLE IF NOT EXISTS`；卸载插件不删数据。
5. **降级**：未装插件时接口 404/503，宿主与其他插件照常工作。插件 `init` 抛异常会被宿主
   捕获并撤销它已注册的路由/扩展，在 `/api/plugins` 中显示为「加载失败」，不阻塞启动。
6. **同步改动**：根 `pom.xml`、本 README 的模块表与产物列表、`.github/workflows/ci.yml` 一并更新；
   改动 SDK 时先在宿主仓库改 `nm-account-plugin-api`，再 `./scripts/sync-sdk.sh`。
7. **不该做成插件的**：账户、密码、会话、鉴权、页面骨架与主题，属于宿主地基。

## 开源协议

本项目采用 **MIT Non-Commercial License（MIT-NC，MIT 非商业许可）**，见 [LICENSE](LICENSE)。
非商业用途可自由使用、修改与再分发（保留版权与许可声明）；商业用途需事先取得版权人 **NanmoWeb** 的书面许可。)
