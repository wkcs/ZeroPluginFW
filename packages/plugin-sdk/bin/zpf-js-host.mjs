#!/usr/bin/env node
// zpf-js-host：兼容 Deno >= 2 与 Node >= 20 的 JS/TS 子进程托管入口。
//
// 支持三种启动模式：
// 1. 单插件 stdio 模式（默认）：`zpf-js-host --plugin-id <id> --entry <file> [--codec msgpack|json]`
// 2. 单插件 UDS 模式：`zpf-js-host --plugin-id <id> --entry <file> --socket <uds_path> [--codec msgpack|json]`
// 3. host_group 共享进程模式：`zpf-js-host --group-control <uds_path> [--codec msgpack|json]`
//    宿主经控制套接字发送 JSON 行命令 `{ "cmd": "mount", "plugin_id": "...", "entry": "...", "socket": "...", "net_allow": [...] }`，
//    在同一 V8/JS 进程内动态加载新插件并为其建立独立 ZPP UDS 会话。

import Module from "node:module";
import net from "node:net";
import path from "node:path";
import process from "node:process";
import { Duplex, Readable, Writable } from "node:stream";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as sdkNamespace from "../src/index.mjs";

const { runPluginSession, ZpfError } = sdkNamespace;

const SDK_ENTRY_URL = new URL("../src/index.mjs", import.meta.url).href;

function isValidExtraModuleSpecifier(spec) {
  if (typeof spec !== "string" || spec.length === 0 || spec.trim() !== spec) {
    return false;
  }
  if (spec === "@zpf/plugin-sdk" || spec.startsWith("@zpf/plugin-sdk/")) {
    return false;
  }
  if (spec === "__proto__" || spec === "constructor" || spec === "prototype") {
    return false;
  }
  if (
    spec.startsWith(".") ||
    spec.startsWith("/") ||
    spec.startsWith("file:") ||
    spec.startsWith("http:") ||
    spec.startsWith("https:") ||
    spec.startsWith("node:")
  ) {
    return false;
  }
  return (
    /^(?:@[A-Za-z0-9][A-Za-z0-9._-]*\/)?[A-Za-z0-9][A-Za-z0-9._-]*$/.test(spec) &&
    !spec.includes("..")
  );
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function stripWindowsVerbatimPrefix(rawPath) {
  if (typeof rawPath !== "string") return rawPath;
  if (rawPath.startsWith("\\\\?\\")) {
    const rest = rawPath.slice(4);
    if (rest.slice(0, 4).toUpperCase() === "UNC\\") {
      return "\\\\" + rest.slice(4);
    }
    return rest;
  }
  return rawPath;
}

/**
 * 解析宿主受控注入的 `ZPF_JS_EXTRA_MODULES` 映射为安全 `Map<specifier, { filePath, fileUrl }>`（防原型污染，fail-closed）。
 */
function parseExtraModules(raw) {
  const map = new Map();
  if (typeof raw !== "string" || raw.trim().length === 0) {
    return map;
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw ZpfError.invalidArgument(
      `解析 ZPF_JS_EXTRA_MODULES 失败: ${err?.message ?? String(err)}`,
    );
  }
  if (
    !parsed ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    (Object.getPrototypeOf(parsed) !== Object.prototype &&
      Object.getPrototypeOf(parsed) !== null)
  ) {
    throw ZpfError.invalidArgument("ZPF_JS_EXTRA_MODULES 必须是纯 JSON 对象");
  }
  for (const [specifier, rawPath] of Object.entries(parsed)) {
    if (!isValidExtraModuleSpecifier(specifier)) {
      throw ZpfError.invalidArgument(`ZPF_JS_EXTRA_MODULES 包含非法模块名: ${specifier}`);
    }
    if (typeof rawPath !== "string" || rawPath.trim().length === 0) {
      throw ZpfError.invalidArgument(`ZPF_JS_EXTRA_MODULES 模块 ${specifier} 路径必须是非空字符串`);
    }
    const cleanPath = stripWindowsVerbatimPrefix(rawPath);
    const filePath = path.resolve(cleanPath);
    const fileUrl = pathToFileURL(filePath).href;
    map.set(specifier, { filePath, fileUrl });
  }
  return map;
}

// 包根由加载器传入。直接启动时仅处理入口目录，不能凭祖先目录名扩大模块格式修正范围。
function pluginPackageRoot(entry, root) {
  const dir = path.dirname(path.resolve(stripWindowsVerbatimPrefix(entry)));
  if (!root) return dir;
  const candidate = path.resolve(stripWindowsVerbatimPrefix(root));
  return candidate !== path.dirname(candidate) && isInsidePlugin(candidate, dir) ? candidate : dir;
}

function isInsidePlugin(root, file) {
  const rel = path.relative(root, file);
  return !path.isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${path.sep}`);
}

function shouldUsePluginEsm(root, url) {
  const file = fileURLToPath(url);
  if (!file.endsWith(".ts") || file.split(path.sep).includes("node_modules")) return false;
  if (!isInsidePlugin(root, file) || !process.permission.has("fs.read", file)) return false;
  // Node 23.11 可能继承包外祖先目录的 CommonJS 声明，即使该目录不可读。
  // 无论是否能看到祖先清单，只保留插件包内的显式声明。
  const manifest = Module.findPackageJSON(url);
  return !manifest || !isInsidePlugin(root, manifest);
}

async function initModuleResolvers(entry = null, root = null) {
  const extraModules = parseExtraModules(process.env.ZPF_JS_EXTRA_MODULES);

  if (typeof Module.registerHooks === "function") {
    const pluginRoot = entry && process.permission && !globalThis.Bun && !globalThis.Deno
      ? pluginPackageRoot(entry, root)
      : null;
    Module.registerHooks({
      resolve(specifier, context, nextResolve) {
        if (specifier === "@zpf/plugin-sdk") {
          return { url: SDK_ENTRY_URL, shortCircuit: true };
        }
        const extra = extraModules.get(specifier);
        if (extra) {
          return { url: extra.fileUrl, shortCircuit: true };
        }
        const resolved = nextResolve(specifier, context);
        if (
          pluginRoot &&
          resolved.format === "commonjs-typescript" &&
          resolved.url.startsWith("file:") &&
          typeof Module.findPackageJSON === "function" &&
          shouldUsePluginEsm(pluginRoot, resolved.url)
        ) {
          return { ...resolved, format: "module-typescript" };
        }
        return resolved;
      },
    });
  } else if (typeof globalThis.Bun?.plugin === "function") {
    // Bun 1.3+ 动态 import() 下 onResolve 无法拦截裸包名（会触发自动安装扫描），优先使用 build.module 注册虚拟模块
    const sdkEntryPath = fileURLToPath(SDK_ENTRY_URL);
    globalThis.Bun.plugin({
      name: "zpf-plugin-sdk-resolver",
      setup(build) {
        if (typeof build.module === "function") {
          build.module("@zpf/plugin-sdk", () => ({
            exports: sdkNamespace,
            loader: "object",
          }));
        } else {
          build.onResolve({ filter: /^@zpf\/plugin-sdk$/ }, () => ({ path: sdkEntryPath }));
        }
      },
    });

    // 逐个加载 extraModules 后立即注册对应的 Bun.plugin，允许后续虚拟模块引用先前已注册的虚拟模块
    let idx = 0;
    for (const [specifier, entry] of extraModules.entries()) {
      const ns = await import(entry.fileUrl);
      const pluginName = `zpf-extra-module-${idx++}`;
      globalThis.Bun.plugin({
        name: pluginName,
        setup(build) {
          if (typeof build.module === "function") {
            build.module(specifier, () => ({
              exports: ns,
              loader: "object",
            }));
          } else {
            const filter = new RegExp(`^${escapeRegExp(specifier)}$`);
            build.onResolve({ filter }, () => ({ path: entry.filePath }));
          }
        },
      });
    }
  }
}

function parseArgs(argv) {
  const opts = {
    pluginId: "",
    entry: "",
    pluginRoot: "",
    socket: "",
    groupControl: "",
    codec: process.env.ZPF_ZPP_CODEC === "json" ? "json" : "msgpack",
    netAllowRaw: process.env.ZPF_JS_NET_ALLOW ?? null,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--plugin-id" && i + 1 < argv.length) opts.pluginId = argv[++i];
    else if (a === "--entry" && i + 1 < argv.length) opts.entry = argv[++i];
    else if (a === "--plugin-root" && i + 1 < argv.length) opts.pluginRoot = argv[++i];
    else if (a === "--socket" && i + 1 < argv.length) opts.socket = argv[++i];
    else if (a === "--group-control" && i + 1 < argv.length) opts.groupControl = argv[++i];
    else if (a === "--codec" && i + 1 < argv.length) opts.codec = argv[++i];
    else if (a === "--net-allow" && i + 1 < argv.length) opts.netAllowRaw = argv[++i];
  }
  return opts;
}

/**
 * 安装进程内 `fetch` 出站主机端口白名单拦截器（03 章第 5.3 节：补齐 Node 网络限制）。
 * `netAllowRaw`: `null` 表示不拦截（如已由 Deno 引擎层强制限制）；`""` 表示禁止一切出站网络；
 * `"api.openai.com:443,example.com:80"` 表示仅允许白名单内的 `host:port`（支持 `*.domain:443` 通配）。
 */
function installFetchGuard(netAllowRaw) {
  if (netAllowRaw === null || typeof globalThis.fetch !== "function") {
    return;
  }
  const rules = netAllowRaw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0);

  const origFetch = globalThis.fetch.bind(globalThis);
  globalThis.fetch = async function zpfGuardedFetch(input, init) {
    let urlObj;
    try {
      if (input instanceof URL) {
        urlObj = input;
      } else if (typeof input === "string") {
        urlObj = new URL(input);
      } else if (input && typeof input.url === "string") {
        urlObj = new URL(input.url);
      } else {
        urlObj = new URL(String(input));
      }
    } catch (e) {
      throw ZpfError.invalidArgument(`无效的 fetch URL: ${e?.message ?? String(e)}`);
    }

    const host = urlObj.hostname.toLowerCase();
    const port =
      urlObj.port ||
      (urlObj.protocol === "https:" || urlObj.protocol === "wss:"
        ? "443"
        : urlObj.protocol === "http:" || urlObj.protocol === "ws:"
          ? "80"
          : "");
    const hostPort = `${host}:${port}`;

    const allowed = rules.some((rule) => {
      if (rule === "*" || rule === "*:*") return true;
      if (rule === hostPort || rule === host) return true;
      const [rHost, rPort] = rule.split(":");
      if (rPort && rPort !== "*" && rPort !== port) return false;
      if (rHost.startsWith("*.")) {
        const suffix = rHost.slice(1); // ".domain.com"
        return host.endsWith(suffix) && host.length > suffix.length;
      }
      return rHost === host;
    });

    if (!allowed) {
      throw ZpfError.permissionDenied(`网络访问未获授权: ${hostPort}`);
    }
    return await origFetch(input, init);
  };
}

function redirectConsoleToStderr() {
  const writeStderr = (...args) => {
    const line = args
      .map((x) => (typeof x === "string" ? x : JSON.stringify(x)))
      .join(" ");
    process.stderr.write(line + "\n");
  };
  console.log = writeStderr;
  console.info = writeStderr;
  console.debug = writeStderr;
  console.warn = writeStderr;
}

async function connectUdsStreams(socketPath) {
  const sock = await new Promise((resolve, reject) => {
    const s = net.createConnection({ path: socketPath });
    s.once("connect", () => resolve(s));
    s.once("error", reject);
  });
  const webDuplex = Duplex.toWeb(sock);
  return { readable: webDuplex.readable, writable: webDuplex.writable, rawSocket: sock };
}

function getStdioStreams() {
  // 保存原始 stdout 引用后再将 console.log 重定向至 stderr，防止污染 ZPP 二进制帧通道
  const readable = Readable.toWeb(process.stdin);
  const writable = Writable.toWeb(process.stdout);
  redirectConsoleToStderr();
  return { readable, writable };
}

async function importPluginEntry(entryPath) {
  const resolved = path.resolve(entryPath);
  const fileUrl = pathToFileURL(resolved).href;
  const mod = await import(fileUrl);
  const def = mod.default ?? mod.plugin;
  if (!def || typeof def.init !== "function") {
    throw ZpfError.incompatible(
      `JS 插件入口 ${entryPath} 未默认导出有效的 definePlugin({ init }) 对象`,
    );
  }
  return def;
}

async function launchSinglePlugin({
  pluginId,
  entry,
  socket,
  codec,
  stdioStreams = null,
  preLoadError = null,
}) {
  const streams = socket
    ? await connectUdsStreams(socket)
    : stdioStreams ?? getStdioStreams();
  let pluginDef = null;
  let loadError = preLoadError;
  if (!loadError) {
    try {
      pluginDef = await importPluginEntry(entry);
    } catch (err) {
      loadError =
        err instanceof ZpfError
          ? err
          : ZpfError.pluginFault(`加载 JS 插件 ${entry} 失败: ${err?.message ?? String(err)}`);
    }
  }

  await runPluginSession({
    readable: streams.readable,
    writable: streams.writable,
    pluginId,
    pluginDef,
    loadError,
    codec,
  });
}

async function runHostGroupDaemon({ groupControl, codec }) {
  redirectConsoleToStderr();
  const ctrlSock = await new Promise((resolve, reject) => {
    const s = net.createConnection({ path: groupControl });
    s.once("connect", () => resolve(s));
    s.once("error", reject);
  });

  const activeSessions = new Set();
  let lineBuf = "";
  ctrlSock.setEncoding("utf8");

  ctrlSock.on("data", (chunk) => {
    lineBuf += chunk;
    let nl;
    while ((nl = lineBuf.indexOf("\n")) >= 0) {
      const line = lineBuf.slice(0, nl).trim();
      lineBuf = lineBuf.slice(nl + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        continue;
      }
      if (msg.cmd === "mount") {
        const { id, plugin_id: pluginId, entry, socket, codec: itemCodec } = msg;
        const p = launchSinglePlugin({
          pluginId,
          entry,
          socket,
          codec: itemCodec ?? codec,
        })
          .catch((e) => {
            process.stderr.write(`[zpf-js-host group] 插件 ${pluginId} 会话退出: ${e?.message ?? e}\n`);
          })
          .finally(() => {
            activeSessions.delete(p);
          });
        activeSessions.add(p);
        ctrlSock.write(JSON.stringify({ id, ok: true, pid: process.pid }) + "\n");
      } else if (msg.cmd === "shutdown") {
        ctrlSock.end();
      }
    }
  });

  await new Promise((resolve) => {
    ctrlSock.once("close", resolve);
    ctrlSock.once("end", resolve);
  });
  await Promise.allSettled([...activeSessions]);
}

async function main() {
  // 1. 最先解析启动参数并安装 fetch 守卫，确保后续任何虚拟模块预加载均处于网络白名单约束之下
  const args = parseArgs(process.argv.slice(2));
  installFetchGuard(args.netAllowRaw);

  if (args.groupControl) {
    redirectConsoleToStderr();
    await initModuleResolvers();
    await runHostGroupDaemon(args);
    process.exit(0);
  }

  if (!args.entry) {
    process.stderr.write("用法: zpf-js-host --plugin-id <id> --entry <mjs> [--socket <uds>]\n");
    process.exit(2);
  }

  // 2. 单插件 stdio 模式必须在加载任何虚拟模块前保存原始 stdout 并重定向 console 到 stderr，防止污染 ZPP 帧通道
  const stdioStreams = args.socket ? null : getStdioStreams();
  let preLoadError = null;
  try {
    await initModuleResolvers(args.entry, args.pluginRoot);
  } catch (err) {
    preLoadError =
      err instanceof ZpfError
        ? err
        : ZpfError.pluginFault(`初始化虚拟模块解析器失败: ${err?.message ?? String(err)}`);
  }

  await launchSinglePlugin({
    ...args,
    stdioStreams,
    preLoadError,
  });
  process.exit(0);
}

main().catch((err) => {
  process.stderr.write(`zpf-js-host 致命错误: ${err?.stack ?? err}\n`);
  process.exit(1);
});
