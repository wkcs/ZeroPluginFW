#!/usr/bin/env bash
# 构建 echo-app 用到的两个插件（动态库），并摆成应用目录：
#
#   <输出目录>/plugins/echo-provider/{zpf.toml, artifacts/<动态库>}
#   <输出目录>/plugins/echo-consumer/{zpf.toml, artifacts/<动态库>}
#
# 插件直接复用 zpf-conformance 里的两个测试插件 crate（echo-provider、echo-consumer），不复制代码；
# 清单取自它们各自的 zpf.toml，并把占位的目标三元组改写成当前宿主的三元组（取自 `rustc -vV` 的 host 行）。
#
# 用法：examples/echo-app/build.sh [--release]
#
# 环境变量（都可选）：
#   ZPF_EXAMPLE_OUT         应用目录，plugins/ 生成在其下；默认是本脚本所在目录
#   ZPF_EXAMPLE_TARGET_DIR  cargo 的 --target-dir；默认依次取 CARGO_TARGET_DIR、<工作区>/target
#   CARGO、RUSTC            指定 cargo / rustc 可执行文件；默认从 PATH 里找
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT="${ZPF_EXAMPLE_OUT:-$SCRIPT_DIR}"
TARGET_DIR="${ZPF_EXAMPLE_TARGET_DIR:-${CARGO_TARGET_DIR:-$ROOT/target}}"
CARGO_BIN="${CARGO:-cargo}"
RUSTC_BIN="${RUSTC:-rustc}"

PROFILE_DIR=debug
CARGO_PROFILE_ARGS=()
case "${1:-}" in
    "") ;;
    --release)
        PROFILE_DIR=release
        CARGO_PROFILE_ARGS=(--release)
        ;;
    *)
        echo "用法: $0 [--release]" >&2
        exit 2
        ;;
esac

# 当前宿主的目标三元组，例如 aarch64-apple-darwin
TRIPLE="$("$RUSTC_BIN" -vV | sed -n 's/^host: //p')"
if [ -z "$TRIPLE" ]; then
    echo "无法从 rustc -vV 取得 host 三元组" >&2
    exit 1
fi

# 动态库文件名的前后缀
case "$(uname -s)" in
    Darwin) LIB_PREFIX=lib; LIB_SUFFIX=dylib ;;
    Linux) LIB_PREFIX=lib; LIB_SUFFIX=so ;;
    MINGW* | MSYS* | CYGWIN*) LIB_PREFIX=; LIB_SUFFIX=dll ;;
    *)
        echo "不支持的系统: $(uname -s)" >&2
        exit 1
        ;;
esac

echo "构建插件（${PROFILE_DIR}，目标三元组 ${TRIPLE}，target-dir ${TARGET_DIR}）" >&2
"$CARGO_BIN" build \
    --manifest-path "$ROOT/Cargo.toml" \
    --target-dir "$TARGET_DIR" \
    ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"} \
    -p echo-provider -p echo-consumer \
    --features echo-provider/zpf_export,echo-consumer/zpf_export

# 每次都从头摆放，避免残留上一次的产物
rm -rf "$OUT/plugins"

install_plugin() {
    local crate_dir="$1" # 插件 crate 所在目录名，同时也是 plugins/ 下的目录名
    local lib_name="${LIB_PREFIX}${crate_dir//-/_}.${LIB_SUFFIX}"
    local src_lib="$TARGET_DIR/$PROFILE_DIR/$lib_name"
    local manifest="$ROOT/crates/zpf-conformance/plugins/$crate_dir/zpf.toml"
    local dest="$OUT/plugins/$crate_dir"

    if [ ! -f "$src_lib" ]; then
        echo "构建之后找不到产物 $src_lib" >&2
        exit 1
    fi
    mkdir -p "$dest/artifacts"
    cp "$src_lib" "$dest/artifacts/$lib_name"

    # 清单里恰好有一行占位目标 `"placeholder-target" = "..."`，改写成当前三元组指向刚复制的产物
    if [ "$(grep -c '^"placeholder-target" = ' "$manifest")" != 1 ]; then
        echo "$manifest 里应当恰好有一行 \"placeholder-target\" 占位目标" >&2
        exit 1
    fi
    sed "s|^\"placeholder-target\" = .*|\"$TRIPLE\" = \"artifacts/$lib_name\"|" "$manifest" >"$dest/zpf.toml"
    echo "已安装 $dest" >&2
}

install_plugin echo-provider
install_plugin echo-consumer
echo "完成。运行: cargo run -p zpf-cli -- run $OUT/zpf.app.toml" >&2
