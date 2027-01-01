/// <reference lib="esnext.disposable" />
// @zpf/plugin-sdk TypeScript 类型声明（严格模式兼容）。

export declare const ErrorCode: {
  readonly OK: 0;
  readonly NOT_FOUND: 1;
  readonly UNAVAILABLE: 2;
  readonly PERMISSION_DENIED: 3;
  readonly INVALID_ARGUMENT: 4;
  readonly INCOMPATIBLE: 5;
  readonly DEADLINE_EXCEEDED: 6;
  readonly CANCELLED: 7;
  readonly RESOURCE_EXHAUSTED: 8;
  readonly PLUGIN_FAULT: 9;
  readonly INTERNAL: 10;
};

export declare const Codec: {
  readonly CBOR: 0;
  readonly JSON: 1;
  readonly RAW: 2;
};

export declare const LogLevel: {
  readonly TRACE: 0;
  readonly DEBUG: 1;
  readonly INFO: 2;
  readonly WARN: 3;
  readonly ERROR: 4;
};

export declare const BORROW_FLAG: bigint;
export declare const DEADLINE_NONE: bigint;
export declare const HANDLE_TAG: 40101;

export type WitResult<T, E> =
  | { readonly tag: "ok"; readonly val: T }
  | { readonly tag: "err"; readonly val: E };

export declare class ZpfError extends Error {
  readonly code: number;
  retryable: boolean;
  details: Uint8Array | null;
  fatal: boolean | null;
  constructor(
    code: number,
    message: string,
    opts?: { retryable?: boolean; details?: Uint8Array | null; fatal?: boolean | null },
  );
  withRetryable(retryable?: boolean): this;
  static notFound(msg: string): ZpfError;
  static unavailable(msg: string, retryable?: boolean): ZpfError;
  static permissionDenied(msg: string): ZpfError;
  static invalidArgument(msg: string): ZpfError;
  static incompatible(msg: string): ZpfError;
  static deadlineExceeded(msg: string): ZpfError;
  static cancelled(msg: string): ZpfError;
  static resourceExhausted(msg: string): ZpfError;
  static pluginFault(msg: string, fatal?: boolean): ZpfError;
  static internal(msg: string): ZpfError;
}

export declare class ServiceRef {
  readonly id: bigint;
  constructor(id: bigint | number);
}

export declare class Handle {
  readonly id: bigint;
  constructor(ctx: HostContext, id: bigint | number, armed?: boolean);
  service(): ServiceRef;
  disarm(): void;
  intoWire(): bigint;
  release(): Promise<void>;
}

export interface OriginEntry {
  readonly name: string;
  readonly version: string;
  readonly publisher: string;
}

export interface CallMetadata {
  readonly caller: string | null;
  readonly origin: ReadonlyArray<OriginEntry>;
  readonly traceparent: string | null;
  readonly deadlineMs: number | null;
  readonly headers: Record<string, string>;
}

export interface InboundCall {
  readonly callId: bigint;
  readonly objectId: bigint;
  readonly method: string;
  readonly payload: Uint8Array;
  readonly codec: number;
  readonly handles: Handle[];
  readonly signal: AbortSignal;
  readonly meta: CallMetadata;
}

export interface OutboundReply {
  readonly payload: Uint8Array;
  readonly codec: number;
  readonly handles: Handle[];
}

export interface InvokeOpts {
  timeoutMs?: number;
  deadlineMs?: number;
  noDeadline?: boolean;
  codec?: number;
  traceparent?: string;
  headers?: Record<string, string> | Array<[string, string]>;
  signal?: AbortSignal;
}

export type WitTypeDesc =
  | { readonly k: "bool" | "u8" | "u16" | "u32" | "u64" | "s8" | "s16" | "s32" | "s64" | "f32" | "f64" | "char" | "string" | "bytes" }
  | { readonly k: "list"; readonly elem: WitTypeDesc }
  | { readonly k: "option"; readonly inner: WitTypeDesc }
  | { readonly k: "tuple"; readonly items: ReadonlyArray<WitTypeDesc> }
  | { readonly k: "result"; readonly ok: WitTypeDesc | null; readonly err: WitTypeDesc | null }
  | { readonly k: "record"; readonly fields: ReadonlyArray<WitFieldDesc> }
  | { readonly k: "enum"; readonly open: boolean; readonly cases: ReadonlyArray<string> }
  | { readonly k: "variant"; readonly open: boolean; readonly cases: ReadonlyArray<{ readonly wit: string; readonly js: string; readonly ty: WitTypeDesc | null }> }
  | { readonly k: "flags"; readonly open: boolean; readonly flags: ReadonlyArray<string> }
  | { readonly k: "ref"; readonly get: () => WitTypeDesc }
  | { readonly k: "own"; readonly resource: string; readonly wrap: (ctx: HostContext, h: Handle) => unknown }
  | { readonly k: "borrow"; readonly resource: string; readonly wrap: (ctx: HostContext, h: Handle) => unknown };

export interface WitFieldDesc {
  readonly wit: string;
  readonly js: string;
  readonly ty: WitTypeDesc;
  readonly optional: boolean;
}

export type MethodSpec =
  | { readonly kind: "unary"; readonly kernel: string; readonly js: string; readonly params: ReadonlyArray<WitFieldDesc>; readonly ret: WitTypeDesc | null }
  | { readonly kind: "serverStream"; readonly kernel: string; readonly js: string; readonly params: ReadonlyArray<WitFieldDesc>; readonly elem: WitTypeDesc }
  | { readonly kind: "serverStreamResult"; readonly kernel: string; readonly js: string; readonly params: ReadonlyArray<WitFieldDesc>; readonly elem: WitTypeDesc; readonly err: WitTypeDesc | null }
  | { readonly kind: "clientStream"; readonly kernel: string; readonly js: string; readonly params: ReadonlyArray<WitFieldDesc>; readonly input: WitTypeDesc; readonly ret: WitTypeDesc | null }
  | { readonly kind: "duplex"; readonly kernel: string; readonly js: string; readonly params: ReadonlyArray<WitFieldDesc>; readonly input: WitTypeDesc; readonly elem: WitTypeDesc }
  | { readonly kind: "duplexResult"; readonly kernel: string; readonly js: string; readonly params: ReadonlyArray<WitFieldDesc>; readonly input: WitTypeDesc; readonly elem: WitTypeDesc; readonly err: WitTypeDesc | null };

export interface ServiceSpec {
  readonly interfaceId: string;
  readonly attributes: Record<string, string>;
  readonly methods: ReadonlyArray<MethodSpec>;
  readonly resources: ReadonlyArray<{ readonly resource: string; readonly methods: ReadonlyArray<MethodSpec> }>;
}

export interface BoundService {
  readonly __zpfBoundService: true;
  readonly spec: ServiceSpec;
  readonly impl: unknown;
}

export interface ContractServer {
  readonly spec: ServiceSpec;
  canHandle(call: InboundCall): boolean;
  dispatch(call: InboundCall): Promise<{ payload: Uint8Array; codec: number; handles: bigint[] }>;
  dispatchStream(call: InboundCall, rawStream: unknown): Promise<void>;
}

export declare class ContractResource<TImpl = unknown> {
  protected readonly _localImpl: TImpl | null;
  constructor(
    state:
      | { kind: "local"; resource: string; impl: TImpl }
      | { kind: "remote"; resource: string; ctx: HostContext; handle: Handle; borrowed: boolean },
  );
  handle(): Handle | null;
  service(): ServiceRef | null;
  /** 幂等释放作用域句柄，触发内核按 LIFO 递归回收整棵子树并级联清理本作用域及子作用域的本地回调。 */
  dispose(): Promise<void>;
  [Symbol.dispose](): void;
  protected _callTarget(): { ctx: HostContext; svc: ServiceRef };
}

export declare class TypedSender<T> {
  readonly sentAny: boolean;
  send(item: T): Promise<void>;
  close(): Promise<void>;
}

export declare class ClientStream<I, R> {
  sender(): TypedSender<I>;
  send(item: I): Promise<void>;
  finish(): Promise<R>;
}

export declare class PendingStream<T, E> {
  ready(): Promise<WitResult<AsyncIterable<T>, E>>;
}

export declare class EffectScope {
  /** 登记清理函数，返回幂等取消句柄；立即取消时会触发该清理。 */
  add(disposeFn: () => void | Promise<void>): () => void;
  /** 按 LIFO 逆序执行作用域内全部清理函数（幂等）。 */
  /** 幂等释放作用域句柄，触发内核按 LIFO 递归回收整棵子树并级联清理本作用域及子作用域的本地回调。 */
  dispose(): Promise<void>;
}

export type HookMode = "observe" | "transform" | "gate" | "collect";
export type FailPolicy = "open" | "closed";
export type Decision = "allow" | "ask" | "defer" | "deny";

export interface DecisionOutcome {
  kind: Decision;
  reason: string | null;
}

export interface HookPointSpec {
  id: string;
  mode: HookMode;
  payloadType?: string;
  matcherField?: string | null;
  timeoutMs?: bigint | number | null;
  fail?: FailPolicy;
  aliases?: string[];
  doc?: string;
}

export interface HookPointInfo {
  id: string;
  mode: HookMode;
  payloadType: string;
  matcherField: string | null;
  timeoutMs: bigint | null;
  fail: FailPolicy;
  aliases: string[];
  doc: string;
}

export interface HookSubscriptionOpts {
  handler?: string;
  matcher?: string | null;
  filter?: Record<string, string> | Array<[string, string]>;
  priority?: number;
  timeoutMs?: bigint | number | null;
  scope?: KernelScope | null;
}

export interface SubscriptionInfo {
  id: bigint;
  subscriber: string;
  dormant: boolean;
  sub: {
    point: string;
    handler: string;
    matcher: string | null;
    filter: Record<string, string>;
    priority: number;
    timeoutMs: bigint | null;
  };
}

export interface ContributionInfo {
  id: bigint;
  owner: string;
  point: string;
  descriptor: Uint8Array;
}

export interface FireContext {
  attrs: Record<string, string>;
  awaitObservers: boolean;
}

export interface FireOpts extends InvokeOpts {
  attrs?: Record<string, string> | Array<[string, string]>;
  awaitObservers?: boolean;
}

export interface HookOutcome {
  decision: DecisionOutcome | null;
  replace: Uint8Array | null;
  patch: string | null;
  updatedInput: Uint8Array | null;
  context: Uint8Array[];
  halt: string | null;
  message: string | null;
}

export interface HookOutcomeInput {
  decision?: { kind: Decision; reason?: string | null } | null;
  replace?: Uint8Array | string | null;
  patch?: string | null;
  updatedInput?: Uint8Array | string | null;
  context?: Array<Uint8Array | string>;
  halt?: string | null;
  message?: string | null;
}

export interface HookRequest {
  readonly point: string;
  readonly handler: string;
  readonly payload: Uint8Array;
  readonly ctx: FireContext;
}

export type HookHandlerFn = (
  req: HookRequest,
) => HookOutcomeInput | void | null | undefined | Promise<HookOutcomeInput | void | null | undefined>;

export interface HookUnsubscribe {
  (): Promise<void>;
  readonly id: bigint;
}

export type ExtEvent =
  | { readonly tag: "pointDeclared"; readonly val: HookPointInfo }
  | { readonly tag: "pointRemoved"; readonly val: string }
  | { readonly tag: "subscribed"; readonly val: [bigint, string] }
  | { readonly tag: "unsubscribed"; readonly val: bigint }
  | { readonly tag: "contributed"; readonly val: [bigint, string] }
  | { readonly tag: "withdrawn"; readonly val: bigint }
  | { readonly $unknown: string; readonly payload?: Uint8Array };

/** 内核层级效应作用域句柄（对应 `zpf:kernel/scope@2.0.0.scope`）。 */
export declare class KernelScope {
  handle(): Handle | null;
  service(): ServiceRef;
  child(label: string): Promise<KernelScope>;
  id(): Promise<bigint>;
  label(): Promise<string>;
  bindRegistration(regId: bigint | number): Promise<void>;
  /** 幂等释放作用域句柄，触发内核按 LIFO 递归回收整棵子树并级联清理本作用域及子作用域的本地回调。 */
  dispose(): Promise<void>;
}

export declare class HostContext {
  pluginId(): string;
  config(): Uint8Array;
  configText(): string;
  register(
    interfaceOrBound: string | BoundService,
    attributes?: Record<string, string> | Array<[string, string]>,
  ): Promise<bigint>;
  /** 注册能力并绑定到指定 KernelScope；绑定失败自动 unregister 回滚。 */
  registerScoped(
    scope: KernelScope,
    interfaceOrBound: string | BoundService,
    attributes?: Record<string, string> | Array<[string, string]>,
  ): Promise<bigint>;
  unregister(registration: bigint | number): Promise<void>;
  registerAnonymous(token: bigint | number): Promise<Handle>;
  lookupOne(
    interfaceReq: string,
    selector?: string,
    mode?: "rebindable" | "sticky",
  ): Promise<ServiceRef>;
  lookupAll(interfaceReq: string, selector?: string): Promise<ServiceRef[]>;
  release(service: ServiceRef | bigint | number): Promise<void>;
  log(level: number, message: string): void;
  invoke(
    service: ServiceRef | bigint,
    method: string,
    payload: Uint8Array,
    codec?: number,
    opts?: InvokeOpts,
  ): Promise<OutboundReply>;
  openStream(
    service: ServiceRef | bigint,
    method: string,
    payload: Uint8Array,
    codec?: number,
    opts?: InvokeOpts,
  ): Promise<unknown>;
  /** 向当前插件作用域登记一条副作用清理函数，返回幂等取消句柄。 */
  effect(disposeFn: () => void | Promise<void>): () => void;
  /**
   * 注册随插件作用域自动回收的周期定时器，返回幂等取消句柄。
   * 同步抛错或返回的 Rejected Promise 会被内部捕获。
   */
  timer(intervalMs: number, fn: () => void | Promise<void>): () => void;
  /** 通过内核 `zpf.kernel/scope@^2` 创建受管层级效应作用域。 */
  createScope(label?: string | null): Promise<KernelScope>;
  /** 向内核 `zpf.kernel/ext@^2` 声明一个 Hook 点。 */
  declareHookPoint(spec: HookPointSpec, opts?: { scope?: KernelScope | null }): Promise<void>;
  /** 登记命名异步 Hook 处理器（供静态 `[[hooks]]` 或显式订阅绑定）。 */
  registerHookHandler(name: string, handler: HookHandlerFn): () => void;
  /** 登记 JS 异步回调并向内核 `zpf.kernel/ext@^2` 订阅 Hook 点；传 `opts.scope` 时仅挂到子作用域本地清理，否则纳入根 EffectScope。 */
  hook(point: string, handler: HookHandlerFn): Promise<HookUnsubscribe>;
  hook(point: string, opts: HookSubscriptionOpts, handler: HookHandlerFn): Promise<HookUnsubscribe>;
  /** 取消一条内核 Hook 订阅并同步清理对应本地回调与作用域挂载项。 */
  unsubscribe(id: bigint | number): Promise<void>;
  /** 通过内核 `zpf.kernel/ext@^2` 触发指定 Hook 点。 */
  fire(point: string, payload?: Uint8Array | string | null, opts?: FireOpts): Promise<HookOutcome>;
  /** 向内核 `zpf.kernel/ext@^2` 声明一个扩展点。 */
  declareExtensionPoint(
    id: string,
    opts?: { schema?: string | null; doc?: string; scope?: KernelScope | null },
  ): Promise<void>;
  /** 向内核 `zpf.kernel/ext@^2` 指定扩展点提交贡献条目，返回贡献 ID。 */
  contribute(
    point: string,
    descriptor: Uint8Array | string,
    opts?: { scope?: KernelScope | null },
  ): Promise<bigint>;
  /** 撤回一条已提交的扩展贡献。 */
  withdraw(id: bigint | number): Promise<void>;
  /** 列出内核已声明的 Hook 点（可按前缀过滤）。 */
  listPoints(prefix?: string | null): Promise<HookPointInfo[]>;
  /** 列出指定 Hook 点的全部订阅快照。 */
  listSubscriptions(point: string): Promise<SubscriptionInfo[]>;
  /** 列出指定扩展点的全部贡献快照。 */
  listContributions(point: string): Promise<ContributionInfo[]>;
  /** 订阅内核 `zpf.kernel/ext@^2` 变更事件流。 */
  watchExt(prefix?: string | null, opts?: InvokeOpts): AsyncGenerator<ExtEvent, void, void>;
  /** 释放当前插件上下文登记的所有副作用（幂等）。 */
  disposeEffects(): Promise<void>;
}

export interface PluginInstanceHooks {
  start?(ctx: HostContext): Promise<void> | void;
  stop?(ctx: HostContext): Promise<void> | void;
  invoke?(
    call: InboundCall,
    ctx: HostContext,
  ): Promise<{ payload: Uint8Array; codec?: number; handles?: Array<Handle | bigint> }>;
  openStream?(call: InboundCall, stream: unknown, ctx: HostContext): Promise<void>;
  exportState?(ctx: HostContext): Promise<Uint8Array> | Uint8Array;
  importState?(state: Uint8Array, ctx: HostContext): Promise<void> | void;
}

export interface PluginDefinition<TInstance extends PluginInstanceHooks | void = void>
  extends PluginInstanceHooks {
  init(ctx: HostContext): Promise<TInstance> | TInstance;
}

export declare function definePlugin<TInstance extends PluginInstanceHooks | void = void>(
  def: PluginDefinition<TInstance>,
): Readonly<PluginDefinition<TInstance>>;

export declare namespace contract {
  type DefaultTimeoutMeta = { readonly kind: "ms"; readonly ms: number } | { readonly kind: "none" } | undefined;

  function callUnary<R>(
    target: { ctx: HostContext; svc: ServiceRef },
    method: string,
    paramsDesc: ReadonlyArray<WitFieldDesc>,
    argsObj: Record<string, unknown>,
    retDesc: WitTypeDesc | null,
    opts?: InvokeOpts,
    defaultTimeout?: DefaultTimeoutMeta,
  ): Promise<R>;

  function openServerStream<T>(
    target: { ctx: HostContext; svc: ServiceRef },
    method: string,
    paramsDesc: ReadonlyArray<WitFieldDesc>,
    argsObj: Record<string, unknown>,
    elemDesc: WitTypeDesc,
    opts?: InvokeOpts,
    defaultTimeout?: DefaultTimeoutMeta,
  ): Promise<AsyncIterable<T>>;

  function openServerStreamResult<T, E>(
    target: { ctx: HostContext; svc: ServiceRef },
    method: string,
    paramsDesc: ReadonlyArray<WitFieldDesc>,
    argsObj: Record<string, unknown>,
    elemDesc: WitTypeDesc,
    errDesc: WitTypeDesc | null,
    opts?: InvokeOpts,
    defaultTimeout?: DefaultTimeoutMeta,
  ): Promise<WitResult<AsyncIterable<T>, E>>;

  function openClientStream<I, R>(
    target: { ctx: HostContext; svc: ServiceRef },
    method: string,
    paramsDesc: ReadonlyArray<WitFieldDesc>,
    argsObj: Record<string, unknown>,
    inDesc: WitTypeDesc,
    retDesc: WitTypeDesc | null,
    opts?: InvokeOpts,
    defaultTimeout?: DefaultTimeoutMeta,
  ): Promise<ClientStream<I, R>>;

  function openDuplexStream<I, T>(
    target: { ctx: HostContext; svc: ServiceRef },
    method: string,
    paramsDesc: ReadonlyArray<WitFieldDesc>,
    argsObj: Record<string, unknown>,
    inDesc: WitTypeDesc,
    elemDesc: WitTypeDesc,
    opts?: InvokeOpts,
    defaultTimeout?: DefaultTimeoutMeta,
  ): Promise<[TypedSender<I>, AsyncIterable<T>]>;

  function openDuplexStreamResult<I, T, E>(
    target: { ctx: HostContext; svc: ServiceRef },
    method: string,
    paramsDesc: ReadonlyArray<WitFieldDesc>,
    argsObj: Record<string, unknown>,
    inDesc: WitTypeDesc,
    elemDesc: WitTypeDesc,
    errDesc: WitTypeDesc | null,
    opts?: InvokeOpts,
    defaultTimeout?: DefaultTimeoutMeta,
  ): Promise<[TypedSender<I>, PendingStream<T, E>]>;

  function localServerStream<T>(
    runFn: (out: TypedSender<T>) => AsyncIterable<T> | Promise<void>,
  ): AsyncIterable<T>;

  function createServer<T>(ctx: HostContext, spec: ServiceSpec, impl: T): ContractServer;
  function bindService<T>(spec: ServiceSpec, impl: T): BoundService;
}

export declare function encodeCborValue(
  desc: WitTypeDesc | null,
  val: unknown,
  handleSink?: ((val: unknown, isBorrow: boolean, resource: string, path: string) => number) | null,
): Uint8Array;

export declare function decodeCborValue<T = unknown>(
  desc: WitTypeDesc | null,
  bytes: Uint8Array,
  handleSource?: ((idx: number, wrap: (ctx: HostContext, h: Handle) => unknown, path: string) => unknown) | null,
): T;
