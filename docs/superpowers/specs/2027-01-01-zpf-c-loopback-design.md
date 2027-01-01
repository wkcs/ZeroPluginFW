# ZPF-C：ADR-021 一次性回环回调捕获与 `zpf.loopback` 技术规格

- 状态：已定稿
- 日期：2027-01-01
- 依据：[ADR-010](../../adr/ADR-010-网络监听权限.md)、[ADR-019](../../adr/ADR-019-多源身份与严格宽松双安全模式.md)、[ADR-021](../../adr/ADR-021-一次性回环回调捕获.md)、[07 安全与权限](../../design/07-安全与权限.md)

## 1. 范围与职责分层

1. **微内核侧（`crates/zpf-contract-kernel`、`crates/zpf-kernel`）**：
   - `zpf:kernel@1.0.0` 的 `@open` 变体 `audit-event` 新增 `loopback-capture(string)`；
   - `KernelPermissions` 新增 `loopback_capture: bool`（默认 `false`），按 `declared ∩ granted` 计算，清单侧（`[permissions]`）与应用配置侧（`[grants."<plugin>"]`）对称支持三种 TOML 写法：`loopback = ["capture"]`、`[permissions.loopback] capture = true`（及 `[grants."<plugin>".loopback] capture = true`）、`"loopback.capture" = true`；
   - `KernelPermissions::full_host()` 必须保持 `loopback_capture: false`（与 `crates/zpf-kernel/src/grants.rs:198` 既有契约注释一致，守住默认拒绝边界）；
   - 路由 ACL（`acl::check_target_invocation`）对目标 `zpf.loopback/redirect` 强制校验 `caller_perms.loopback_capture == true`，缺失即拒并写 `AuditEvent::AclDenied`；
   - 运行期授权调整（`acl::check_update_grants_with_context`）禁止调整 `loopback` 与 `loopback.*`；
   - `SecurityPolicy` 新增 `allow_loopback_capture: bool`（`strict` 默认 `false`、`permissive`/`dev` 默认 `true`，Policy Ceiling 单向 `&&` 收紧）；
   - `AppProfile::validate` 在 `app.mode = "production"` 下检测到 `[grants]` 含 `loopback.capture`（覆盖上述全部三种 TOML 写法）且 `[kernel] allow_production_loopback` 为 `false` 时直接校验失败；
   - `zpf_kernel::loopback` 提供异步审批 trait `LoopbackApprover`、请求/裁决结构与内核控制器 `LoopbackController`，经 `HostCtx` 向受信任的 `zpf.loopback` 服务暴露受限门禁与审计入口。
2. **宿主侧官方插件（`plugins/zpf.loopback`）**：
   - 提供唯一 WIT 接口 `zpf.loopback/redirect@1.0.0`；
   - 在宿主进程内创建并托管一次性回环 TCP 监听（调用方沙箱插件无需 `net` 权限）；
   - 通过匿名能力对象 `own<capture>` 承载单次监听生命周期。

## 2. WIT 契约（`zpf:loopback@1.0.0`）

```wit
package zpf:loopback@1.0.0;

interface redirect {
  record capture-request {
    path: string,
    timeout-ms: u64,
    success-html: option<string>,
    bind-host: option<string>,
  }

  record captured {
    query: list<tuple<string, string>>,
  }

  resource capture {
    redirect-uri: func() -> string;
    /// @timeout(none)
    wait: func() -> result<captured, string>;
  }

  open: func(req: capture-request) -> result<own<capture>, string>;
}
```

- `bind-host` 为可选字段（CBOR 解码 `default` 为 `None`，缺省等价 `"127.0.0.1"`），用于兼容 RFC 8252 第 7.3 节 IPv4/IPv6 双回环地址并支持从接口层校验非回环拒绝；
- 资源方法在线协议上的方法名遵循 `zpf-bindgen` 规则：`open`、`capture.redirect-uri`、`capture.wait` 与内核 `$release`。

## 3. 权限与双安全模式裁决真值表

| 安全模式 | `loopback.capture` 生效权限 | `policy.allow_loopback_capture` | `LoopbackApprover` | 裁决与返回码 | 审计事件 |
| --- | --- | --- | --- | --- | --- |
| 任意 | `false` | 任意 | 不调用 | 拒绝（`PermissionDenied`） | `AclDenied`（以及二次校验触发时追加 `LoopbackCapture(action=denied)`） |
| `strict` | `true` | `false`（默认） | 不调用 | 拒绝（`PermissionDenied`） | `LoopbackCapture(action=denied ... reason=strict_policy_disallowed)` |
| `strict` | `true` | `true`（显式） | 未注册则放行；已注册则同时须允许 | 允许 / 拒绝 | `LoopbackCapture(action=approved/denied ...)` |
| `permissive` | `true` | `false`（被收紧） | 不调用 | 拒绝（`PermissionDenied`） | `LoopbackCapture(action=denied ... reason=permissive_policy_disallowed)` |
| `permissive` | `true` | `true`（默认） | 未注册 | **fail-closed 拒绝**（`PermissionDenied`） | `LoopbackCapture(action=denied ... reason=no_approver_registered)` |
| `permissive` | `true` | `true`（默认） | 每次调用返回 `Allow`/`Deny` | 按裁决放行/拒绝（不缓存） | `LoopbackCapture(action=approved/denied ...)` |
| `dev` | `true` | `true`（默认） | 已注册则调用；未注册则放行 | 按裁决或默认放行 | `LoopbackCapture(action=approved/denied ...)` |

## 4. HTTP/1.1 安全边界

- **绑定白名单**：仅精确匹配 `"127.0.0.1"` 或 `"::1"`，端口固定为 `0`；绑定后再次断言 `local_addr.ip() == bind_ip && local_addr.ip().is_loopback() && local_addr.port() != 0`；
- **路径校验**：非空、以 `/` 开头、长度 ≤ 256、不含 `?` / `#` / `..` / `\` / 空白 / 控制字符；入站请求的 request-target 路径部分须与 `req.path` 精确匹配；
- **超时与并发上限**：`0 < timeout-ms <= min(cfg.max_timeout_ms, 600_000)`；同时活跃监听数默认上限 `8`；
- **严格一次性与非法首连即终止**：`listener.accept()` 返回首个连接后立刻 `drop(listener)` 释放端口；同一 `capture` 句柄第二次 `wait()` 返回错误。首个 TCP 连接若为非超时非法请求（如非 `GET`、路径不匹配、Host 不匹配或超长），立即返回对应 HTTP 4xx、写入 `action=rejected` 并终止本次捕获会话；若为首连读头超时，则返回 `408 Request Timeout`、写入 `action=timeout ... reason=header_read_timeout` 并终止本次捕获会话（均不重试等待后续连接）；
- **防 DNS Rebinding 与防 DoS**：核验 `peer_addr.ip().is_loopback()`；单 `Host` 头须精确匹配已绑定回环地址与端口（绑定 `127.0.0.1` 时仅接受 `Host: 127.0.0.1:<bound_port>`，绑定 `::1` 时仅接受 `Host: [::1]:<bound_port>`，不允许省略端口，亦不允许跨地址族匹配）；仅允许 `GET`、请求头上限 `16 KiB`、单连接读超时 `5 s`；
- **查询串解码与载荷上限**：`query` 按 `application/x-www-form-urlencoded`（`%XX` 与 `+`）解码，保留重复键与无值键（值置为空串）；限制查询参数条数上限（默认 `64` 条）与 `success-html` 长度上限（默认 `64 KiB`）；
- **响应安全头**：固定下发 `Content-Type: text/html; charset=utf-8`、`Cache-Control: no-store`、`Pragma: no-cache`、`Referrer-Policy: no-referrer`、`X-Content-Type-Options: nosniff`、`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`、`Connection: close`。

## 5. 审计事件格式与脱敏不变量

全部事件经 `AuditEvent::LoopbackCapture(String)` 写入 `zpf.kernel/lifecycle.audit` 流，全生命周期均须携带 `mode=<mode>`：
- `action=approved caller=<plugin> mode=<mode> bind=<ip> path=<path> timeout_ms=<ms>`
- `action=denied caller=<plugin> mode=<mode> bind=<ip> path=<path> reason=<reason>`
- `action=opened caller=<plugin> mode=<mode> bind=<ip> port=<port> path=<path> timeout_ms=<ms>`（同步在监听启动前发出，确保早于任何终态事件，同时打 `tracing::warn!`）
- `action=rejected caller=<plugin> mode=<mode> bind=<ip> [port=<port>] path=<path> reason=<reason>`（仅记录已校验的预期路径 `req.path` 与固定错误分类 `reason`，严禁回显原始请求行、未校验的 request-target 或查询串）
- `action=captured caller=<plugin> mode=<mode> bind=<ip> port=<port> path=<path> query_count=<n> query_keys=<k1,k2>`（`query_keys` 须对键名做安全字符过滤/转义以防空格、`=`、`,`、CRLF 审计注入，并限制键数量与单键长度上限，严禁包含任何参数值）
- `action=timeout caller=<plugin> mode=<mode> bind=<ip> port=<port> path=<path> [timeout_ms=<ms>|reason=...]`
- `action=closed caller=<plugin> mode=<mode> bind=<ip> port=<port> path=<path> reason=released_or_stopped`

## 6. 安全测试验收矩阵

1. 无权限拒绝（4 象限 ACL + `update-grants` 拒绝）；
2. 非回环拒绝（请求 `bind_host` 非回环、`default_bind_host` 非回环配置、`Host` 头 DNS Rebinding）；
3. IPv4 与 IPv6 一次性捕获 + 二次 TCP 连接 `ConnectionRefused` + 重复 `wait()` 拒绝；
4. 超时关闭（等待中超时 + 未调用 `wait()` 后台自动超时关闭防泄漏）；
5. 句柄 Drop 触发 `$release` 提前关闭端口；
6. `permissive` 审批回调（未注册 fail-closed、拒绝、每次均触发不缓存）；
7. `strict` 策略显式允许、Policy Ceiling 不可降级与生产环境 `zpf.app.toml` 校验拒绝；
8. 全路径 `AuditEvent::LoopbackCapture` 产生且不含敏感查询参数值。
