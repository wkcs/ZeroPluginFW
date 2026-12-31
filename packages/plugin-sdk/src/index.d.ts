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
  add(disposeFn: () => void | Promise<void>): () => void;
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
  effect(disposeFn: () => void | Promise<void>): () => void;
  timer(intervalMs: number, fn: () => void): () => void;
  contribute(
    point: string,
    descriptor: Record<string, unknown>,
    handler: (...args: any[]) => unknown,
  ): () => void;
  listContributions(point: string): Array<{
    point: string;
    descriptor: Record<string, unknown>;
    handler: (...args: any[]) => unknown;
  }>;
  hook<T = unknown>(
    point: string,
    opts: { priority?: number } | ((payload: T) => T | Promise<T>),
    handler?: (payload: T) => T | Promise<T>,
  ): () => void;
  runWaterfall<T = unknown>(point: string, initial: T): Promise<T>;
  on<T = unknown>(topic: string, handler: (payload: T) => void | Promise<void>): () => void;
  emitEvent<T = unknown>(topic: string, payload: T): Promise<void>;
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
