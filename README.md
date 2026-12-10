# 会员空间平台 · 会话吊销与令牌失效（S2-IAM-010）

面向商务会员空间平台的 IAM 会话服务：短期访问令牌、长期刷新令牌、登出、强制下线、角色变更后的令牌失效、会话列表 IP 脱敏。技术栈 Python 3.11 / FastAPI / SQLAlchemy 2 / Alembic，PostgreSQL 16 语义，测试可在 SQLite 上跑通。

仓库中的组织名、姓名、邮箱、内网 IP 全部为虚构样例；不包含任何客户名称或真实个人信息。

## 能力

- 登录签发 access token（JWT HS256，默认 300 秒）与 refresh token（默认 14 天），refresh 与 `auth_sessions` 行绑定（只存 SHA-256 摘要）。
- 登出：当前 session 写入 `revoked_at/revoke_reason=logout`，当前 access token 的 `jti` 写入 Redis 黑名单（TTL = 令牌剩余有效期），旧 token 立即 401。
- 强制下线：管理端接口吊销该员工全部 session 并递增 `users.token_version`，全部 refresh 一律 401。
- 角色变更：按订单点名字段递增 `users.token_version`（+1），同时递增内部 `role_version`；不吊销 session。旧 access token 立即失效（先命中 `ROLE_VERSION_MISMATCH`）；旧 refresh 也因版本快照不匹配被拒（先命中 `TOKEN_VERSION_MISMATCH`），必须重新登录；重新登录签发的 access token 含新角色。
- 改密 / 重置密码 / 关闭或重置 TOTP / 锁定或停用：吊销该员工全部 session 并递增 `token_version`（必须重新登录），钩子见 `app/services/session_events.py`。
- 会话列表：只回显 IP 前三段，IPv4 为 `10.20.30.x`，IPv6 为 `2001:db8:abcd::x`，IPv4-mapped IPv6 按 IPv4 处理。
- 受保护接口统一走 `app/deps.py:get_auth`：签名与过期 → jti 黑名单 → session 状态（Redis 缓存 60 秒）→ 用户状态 → 角色快照版本 → token 版本。
- 所有吊销动作写 `auth_events`（`session_revoked` / `role_changed` / `password_changed` / `password_reset` / `totp_disabled` / `totp_reset` / `user_locked` / `user_disabled`）。

## 目录

```
app/                 FastAPI 应用（config/db/models/security/deps/routers/services）
alembic/             数据库迁移（0001_initial）
scripts/seed.py      写入虚构管理员与员工账号
scripts/selfcheck.py 离线自检（AC1–AC6 核心链路）
scripts/run_evidence.py  跑 AC 用例并产出 reports/
tests/               按 AC 拆分的 pytest 用例
reports/             机器可读证据（已生成并提交）
```

## 本地运行（SQLite，零外部依赖）

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

$env:JWT_SECRET = (python -c "import secrets; print(secrets.token_urlsafe(32))")
$env:AUTO_CREATE_TABLES = "true"
python scripts/seed.py
python -m uvicorn app.main:app --port 8000
```

启动后：`GET /healthz`、`POST /api/iam/auth/login`、`GET /api/iam/me`、`GET /api/iam/me/sessions` 等接口可用。默认数据库文件为当前目录下的 `iam_dev.db`；本地演示需像上面一样显式设 `AUTO_CREATE_TABLES=true` 才会在启动时自动建表（默认 `false`，生产走 Alembic）。`scripts/seed.py` 自己调用 `init_db()`，不依赖该开关。

## PostgreSQL 16 模式

业务代码使用 SQLAlchemy 通用类型：JSON 在 PostgreSQL 上自动使用 JSONB，UUID 使用原生 UUID；没有依赖仅 PostgreSQL 可用的部分索引，唯一性由应用层与唯一索引共同保证。

```powershell
$env:DATABASE_URL = "postgresql+psycopg://iam_user:password@db-host:5432/iam"
$env:JWT_SECRET = (python -c "import secrets; print(secrets.token_urlsafe(32))")
$env:REDIS_URL = "redis://redis-host:6379/0"
$env:APP_ENV = "production"
$env:AUTO_CREATE_TABLES = "false"
python -m alembic upgrade head
python scripts/seed.py
python -m uvicorn app.main:app --port 8000
```

SQLite 下也可以用 `DATABASE_URL=sqlite+pysqlite:///./iam_dev.db` 配 `AUTO_CREATE_TABLES=false` 后执行 `python -m alembic upgrade head`，迁移脚本对两种后端均可执行。

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite+pysqlite:///./iam_dev.db` | 数据库连接串（PostgreSQL 或 SQLite） |
| `APP_ENV` | `development` | 设为 `production` / `prod` 时启用生产闸（见「安全默认」） |
| `JWT_SECRET` | 无默认，必填 | 必须由环境注入，长度 ≥ 32；缺失或过短时启动即失败，仓库内无示例值 |
| `ACCESS_TTL_SECONDS` | `300` | access token 有效期 |
| `REFRESH_TTL_SECONDS` | `1209600` | refresh token / session 有效期 |
| `SESSION_CACHE_TTL_SECONDS` | `60` | session 吊销状态 Redis 缓存时长 |
| `REDIS_URL` | 空 | 开发环境为空时使用进程内 Redis 语义 mock；`APP_ENV=production` 时为空直接拒绝启动 |
| `BCRYPT_ROUNDS` | `12` | 测试环境用 4 加速 |
| `TRUST_PROXY_HEADERS` | `false` | 是否信任网关写入的 `X-Forwarded-For`；仅在可信网关会覆写该头时显式设为 `true` |
| `AUTO_CREATE_TABLES` | `false` | 启动时是否自动建表；本地演示显式设 `true`，生产走 Alembic |

## 安全默认

- `JWT_SECRET` 无默认值，缺失（或仅空白）时 `RuntimeError`，长度小于 32 字符同样 `RuntimeError`；仓库与文档不提供可用的示例密钥，复现命令用 `python -c "import secrets; print(secrets.token_urlsafe(32))"` 现场生成。
- `AUTO_CREATE_TABLES` 默认 `false`：生产库结构由 Alembic 管理，只有本地演示显式设为 `true`；`scripts/seed.py` 自己 `init_db()`，不受该开关影响。
- `APP_ENV=production`（或 `prod`）时启动即校验：`DATABASE_URL` 为 SQLite → `RuntimeError`；`REDIS_URL` 为空 → `RuntimeError`（进程内 Redis 不允许用于生产）。开发/测试默认 `development`，行为不变。
- `TRUST_PROXY_HEADERS` 默认 `false`；只有可信网关会覆写 `X-Forwarded-For` 时才显式开启。

## 接口

| 方法 | 路径 | 鉴权 | 说明 |
| --- | --- | --- | --- |
| POST | `/api/iam/auth/login` | 无 | 邮箱 + 密码换 access/refresh |
| POST | `/api/iam/auth/refresh` | refresh token | 换发 access（每次轮换 refresh） |
| POST | `/api/iam/auth/logout` | access token | 吊销当前 session + jti 黑名单 |
| GET | `/api/iam/me` | access token | 当前用户与角色 |
| GET | `/api/iam/me/sessions` | access token | 本人有效会话，IP 已脱敏 |
| DELETE | `/api/iam/me/sessions/{sid}` | access token | 下线指定会话（仅本人） |
| POST | `/api/iam/users/{id}/force-logout` | `iam.user.manage` | 吊销该员工全部会话 |
| POST | `/api/iam/users/{id}/roles` | `iam.role.manage` | 变更角色，递增 `token_version` 与 `role_version` |
| POST | `/api/iam/users/{id}/reset-password` | `iam.user.manage` | 重置密码并吊销全部会话 |
| POST | `/api/iam/me/password` | access token | 员工自助改密（校验旧密码），吊销全部会话 |
| POST | `/api/iam/me/totp/disable` | access token | 关闭 TOTP，吊销全部会话 |
| POST | `/api/iam/me/totp/reset` | access token | 重置 TOTP，吊销全部会话 |
| POST | `/api/iam/users/{id}/lock` | `iam.user.manage` | 锁定账号并吊销全部会话 |
| POST | `/api/iam/users/{id}/disable` | `iam.user.manage` | 停用账号并吊销全部会话 |

错误响应格式固定为 `{"code": "...", "message": "..."}`。错误码：`UNAUTHENTICATED`、`INVALID_TOKEN`、`TOKEN_EXPIRED`、`SESSION_REVOKED`、`SESSION_EXPIRED`、`ROLE_VERSION_MISMATCH`、`TOKEN_VERSION_MISMATCH`、`USER_DISABLED`、`PERMISSION_DENIED`、`INVALID_CREDENTIALS`、`INVALID_REFRESH_TOKEN`、`INVALID_CURRENT_PASSWORD`、`WEAK_PASSWORD`。

## 验收标准与证据

| AC | 用例文件 | 断言要点 | 证据 |
| --- | --- | --- | --- |
| AC1 登出后旧 access token 401 | `tests/test_ac1_logout.py` | 登录 → `/api/iam/me` 200 → logout → 同 token 401 `SESSION_REVOKED`；清空 session 状态缓存后仍 401（DB 为准）；伪造签名的 access token 调 logout → 401 `INVALID_TOKEN` 且黑名单无新增键；另有 `JWT_SECRET` 必填与长度门槛、`APP_ENV=production` 拒绝 SQLite/缺 Redis、`app/` 无默认密钥字面量三条用例；DB `revoke_reason=logout`、jti 在黑名单 | `reports/ac1-logout.log` |
| AC2 强制下线后全部 refresh 401 | `tests/test_ac2_force_logout.py` | 3 个 session → 管理端 force-logout → 3 个 refresh 全部 401 `SESSION_REVOKED`；DB 3 条 `force_logout`、`token_version=2` | `reports/ac2-force-logout.log` |
| AC3 角色变更后旧 access/refresh 均拒绝、重新登录拿新角色 | `tests/test_ac3_role_change.py` | 旧 access 401 `ROLE_VERSION_MISMATCH`；旧 refresh 401 `TOKEN_VERSION_MISMATCH`；重新登录后 claims `roles=["admin"]`、`rv=2`、`tv=2`，`/api/iam/me` 200；用户 `token_version`/`role_version` 1→2、session 未吊销；`test_refresh_version_matrix` 覆盖无版本变更 refresh 200、角色变更后旧 refresh 401、强制下线/改密后 refresh 401 | `reports/ac3-role-change.log` |
| AC4 会话列表 IP 只显示前三段 | `tests/test_ac4_ip_masking.py` | `10.20.30.5 → 10.20.30.x`；`2001:db8:abcd:1234:... → 2001:db8:abcd::x`；响应中不含第四段原值；关闭信任后伪造的 `X-Forwarded-For` 不落库 | `reports/ac4-ip-masking.log` |
| 附加：过期与吊销错误码区分 | `tests/test_ac5_expiry.py` | 过期 access → 401 `TOKEN_EXPIRED`；已吊销 → 401 `SESSION_REVOKED` | `reports/ac5-token-expiry.log` |
| 返修项 2：自动触发点 | `tests/test_ac6_auto_triggers.py` | 自助改密/TOTP 关闭/TOTP 重置/锁定/停用后，该员工全部 session 落 `revoked_at` 与对应 `reason_code`、`token_version=2`、旧 access/refresh 401 | `reports/ac6-auto-triggers.log` |

## 一键复现

```bash
python -m pytest -q
python scripts/run_evidence.py
```

`run_evidence.py` 分别执行每个 AC 用例文件，把 pytest 输出写入 `reports/acN-*.log`，并把每个用例的机器行汇总到 `reports/summary.json`（每行一个 JSON 对象）。任一 AC 失败时脚本退出码非 0。

用例运行过程中还会打印可直接 grep 的机器行，例如：

```
CASE {"ac": "AC1", "case": "me_after_logout_same_token", "code": "SESSION_REVOKED", "status": 401}
CASE {"ac": "AC2", "case": "admin_force_logout", "body": {"revoked_sessions": 3, "token_version": 2}, "status": 200}
```

`summary.json` 中每个 AC 另有一条 `{"case": "ac_result", "passed": true, "exit_code": 0, ...}` 汇总行。

## 离线自检

`python scripts/selfcheck.py` 只用标准库 + FastAPI TestClient + 内存 SQLite，脚本内 setdefault `JWT_SECRET`，不需要 PostgreSQL、Redis 或预置环境；串起 AC1–AC6 核心链路并打印可 grep 的 CASE 行，末行固定为 `SELFCHECK_OK` / `SELFCHECK_EXIT=0`。

## 设计要点

- access token 载荷：`sub`、`sid`、`jti`、`typ=access`、`roles`、`rv`（role_version）、`tv`（token_version）、`iat`、`exp`、`iss`。refresh token 载荷：`sub`、`sid`、`jti`、`typ=refresh`、`roles`、`rv`、`tv`。
- 登出同时做两件事：session 置为 revoked（DB 为准）与 jti 黑名单（覆盖“同一 session 旧 token”场景）；`get_auth` 两道都查。
- session 状态在 Redis 缓存 60 秒；所有吊销路径写缓存为 revoked，因此本进程内立即生效，多实例部署时最迟 60 秒收敛，满足“吊销后 60 秒内全部失效”。
- 角色变更同时递增 `role_version` 与 `token_version`：`get_auth` 先比 `rv` 再比 `tv`，因此旧 access 稳定返回 `ROLE_VERSION_MISMATCH`（两种错误码对客户端的可观察结果一致：401，且需重新签发 access）；单独把 `token_version` 拨高时会以 `TOKEN_VERSION_MISMATCH` 拒绝（AC3 的 `token_version_gate` 用例）。refresh 同样校验 `rv`/`tv`（`app/routers/auth.py:121-124`）：版本不一致返回 401，角色变更后旧 refresh 返回 `TOKEN_VERSION_MISMATCH`，必须重新登录。
- IP 脱敏只发生在输出层，数据库保留原始 IP 供审计；脱敏函数在 `app/services/ipmask.py`。

### 两个版本号与订单字段的对应关系

| 字段 | 语义 | 何时递增 | 与订单原文的对应 |
| --- | --- | --- | --- |
| `users.token_version` | 访问令牌版本（订单点名字段） | 角色授予/撤销、强制下线、改密/重置密码、TOTP 关闭/重置、锁定/停用 | 订单中的 `token_version`；角色变更按原文递增 |
| `users.role_version` | 角色快照版本（内部实现用） | 仅角色授予/撤销 | 不是订单字段；让旧 access 携带的 `rv` 立即不匹配，对外错误码固定为 `ROLE_VERSION_MISMATCH` |

`get_auth` 先比较 `rv` 再比较 `tv`。因为角色变更时两个版本号同时递增，旧 access 会稳定返回 `ROLE_VERSION_MISMATCH`；即使只拨高 `token_version`，校验也会以 `TOKEN_VERSION_MISMATCH` 拒绝。旧 access 一律 401；session 不吊销，但旧 refresh 也因版本不一致 401，需重新登录换新角色。

`role_version` 是内部角色快照版本，不是订单字段；`token_version` 是订单点名字段。两者同时 +1 时外部可观察结果一致；refresh 同时校验两者，版本陈旧返回 `TOKEN_VERSION_MISMATCH`/`ROLE_VERSION_MISMATCH`，不再静默换发。

### 自动触发钩子（返修项 2）

所有钩子位于 `app/services/session_events.py`，内部调用 `revoke_all_sessions(..., increment_token_version=True)` 并写 `auth_events`；调用方负责 `commit`。

| 钩子 | 触发接口 | `reason_code` |
| --- | --- | --- |
| `on_password_changed(user_id)` | `POST /api/iam/me/password` | `password_changed` |
| `on_password_reset(user_id)` | `POST /api/iam/users/{id}/reset-password` | `password_reset` |
| `on_totp_disabled(user_id)` | `POST /api/iam/me/totp/disable` | `totp_disabled` |
| `on_totp_reset(user_id)` | `POST /api/iam/me/totp/reset` | `totp_reset` |
| `on_user_locked(user_id)` | `POST /api/iam/users/{id}/lock` | `user_locked` |
| `on_user_disabled(user_id)` | `POST /api/iam/users/{id}/disable` | `user_disabled` |

## 已知边界与 mock

- 未配置 `REDIS_URL` 时使用**进程内** Redis 语义实现（`app/redis_store.py` 的 `InMemoryRedis`，`setex/get/exists/delete/ttl`，带过期）。这是开发默认行为；`APP_ENV=production` 时启动即拒绝（缺 `REDIS_URL` → `RuntimeError`）。多实例部署必须配置真实 Redis，否则吊销状态与 jti 黑名单不跨进程共享，“60 秒内收敛”也不成立。
- 测试只使用内存 SQLite 与进程内 Redis，不需要外部数据库或 Redis 服务；SQLite/进程内 Redis 仅为开发与测试默认，`APP_ENV=production` 下 SQLite 与缺失 Redis 都会启动失败。未在 CI 连接真实 PostgreSQL / Redis，PostgreSQL 兼容性由 SQLAlchemy 通用类型、JSONB variant 与可移植 Alembic 迁移保证。
- `TRUST_PROXY_HEADERS` 默认 `false`，不信任客户端可写的 `X-Forwarded-For`，伪造头不生效；只有服务部署在可信网关之后、且网关会覆写该头时才显式设为 `true`。测试环境为复现多来源 IP 用例在 `tests/conftest.py` 中单独开启。
- 角色到权限点是静态映射（`admin` / `staff`），真实平台应接入权限中心；本单只覆盖接口与吊销语义。
- TOTP 密钥与校验逻辑不在本单范围：`POST /api/iam/me/totp/disable` 与 `/me/totp/reset` 表示“关闭/重置已完成”事件并调用 `on_totp_disabled` / `on_totp_reset`；接入真实身份模块后由它完成校验并调用同一钩子。锁定/停用会置 `is_active=false` 并吊销全部会话。全部钩子见 `app/services/session_events.py`。
- access token 轮换与 refresh 轮换采用简单策略，未实现令牌家族检测与重放告警。
- 发送邮件、审计外送、限流不在本单范围。
- 订单原文期望角色变更后 refresh 直接换发新角色、无需重新登录；安全评审指出 refresh 不校验版本会让旧 refresh 在角色变更后仍可用。本实现选择在 refresh 校验 `rv`/`tv`：角色变更后旧 refresh 401，需重新登录后拿新角色。这是与订单字面语义的已知差异，AC3 机器行已明示 `refresh_status=401` 与 `source=relogin`。

## 虚构样例账号

`scripts/seed.py` 默认创建 `admin@example.com`（角色 `admin`）与 `staff@example.com`（角色 `staff`），密码来自 `SEED_PASSWORD`；未设置时脚本生成随机密码并只打印一次，不落盘。
