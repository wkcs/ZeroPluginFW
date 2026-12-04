//! `zero.tool.fs`：工作区文件工具集插件（`fs.read`、`fs.write`、`fs.edit`、`fs.grep`）。
//!
//! 演示特性：
//! 1. 同一插件对 `zero.tool/tool@1.0.0` 注册多次，以 `name=*` 属性区分；
//! 2. 利用内核不可伪造的 `Metadata.origin` 进行混淆代理防护（09 章第 5 节：拒绝绕过 `zero.agent` 的直接调用）；
//! 3. 严格限制所有读写、编辑与搜索路径位于配置的 `workspace_root` 之内，防止 `..` 穿越。

use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use zero_contracts::zero_tool::{
    tool::{self, Tool, ToolServer},
    types::{ToolDescriptor, ToolError, ToolOutput},
};
use zpf_codec::WitResult;
use zpf_sdk::prelude::*;

tokio::task_local! {
    static INBOUND_META: Metadata;
}

#[derive(Debug, Clone, Default, Deserialize)]
struct FsToolConfig {
    #[serde(default)]
    workspace_root: Option<String>,
    /// 为 true 时强制校验 `origin` 链中必须包含 `zero.agent`（默认开启）。
    #[serde(default = "default_true")]
    require_agent_origin: bool,
}

fn default_true() -> bool {
    true
}

struct FsToolsImpl {
    workspace_root: PathBuf,
    require_agent_origin: bool,
}

impl FsToolsImpl {
    fn current_tool_name() -> String {
        INBOUND_META
            .try_with(|m| m.headers.get("x-tool-name").cloned().unwrap_or_default())
            .unwrap_or_default()
    }

    fn check_agent_origin(&self) -> std::result::Result<(), ToolError> {
        if !self.require_agent_origin {
            return Ok(());
        }
        let allowed = INBOUND_META
            .try_with(|m| m.origin.iter().any(|entry| entry.name == "zero.agent"))
            .unwrap_or(false);
        if !allowed {
            return Err(ToolError::Denied(
                "拒绝绕过 zero.agent 直接调用工具（origin 鉴权失败）".into(),
            ));
        }
        Ok(())
    }

    fn resolve_workspace_path(&self, rel_or_abs: &str) -> std::result::Result<PathBuf, ToolError> {
        let p = Path::new(rel_or_abs);
        if p.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(ToolError::Denied(format!(
                "路径 `{rel_or_abs}` 包含 `..`，禁止越出工作区"
            )));
        }
        let joined = if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.workspace_root.join(p)
        };
        // 对已存在父目录做 canonicalize 校验，兼容新建文件
        if let Some(parent) = joined.parent() {
            if parent.exists() {
                let canon_parent = parent
                    .canonicalize()
                    .map_err(|e| ToolError::Failed(format!("解析目录失败: {e}")))?;
                if !canon_parent.starts_with(&self.workspace_root) {
                    return Err(ToolError::Denied(format!(
                        "路径 `{rel_or_abs}` 越出了工作区 `{}`",
                        self.workspace_root.display()
                    )));
                }
            }
        }
        if !joined.starts_with(&self.workspace_root) {
            return Err(ToolError::Denied(format!(
                "路径 `{rel_or_abs}` 不在工作区 `{}` 内",
                self.workspace_root.display()
            )));
        }
        Ok(joined)
    }

    fn grep_recursive(
        dir: &Path,
        root: &Path,
        pattern: &str,
        matches: &mut Vec<String>,
    ) -> std::io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                Self::grep_recursive(&path, root, pattern, matches)?;
            } else if path.is_file() {
                if let Ok(content) = std::fs::read_to_string(&path) {
                    let rel = path.strip_prefix(root).unwrap_or(&path);
                    for (idx, line) in content.lines().enumerate() {
                        if line.contains(pattern) {
                            matches.push(format!("{}:{}:{}", rel.display(), idx + 1, line));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[zpf_sdk::async_trait]
impl Tool for FsToolsImpl {
    async fn describe(&self) -> Result<ToolDescriptor> {
        let name = Self::current_tool_name();
        let (n, desc, schema) = match name.as_str() {
            "fs.write" => (
                "fs.write",
                "将文本写入工作区内的指定文件（自动创建父目录）",
                r#"{"type":"object","required":["path","content"]}"#,
            ),
            "fs.edit" => (
                "fs.edit",
                "替换工作区文件中的精确文本片段",
                r#"{"type":"object","required":["path","old_text","new_text"]}"#,
            ),
            "fs.grep" => (
                "fs.grep",
                "在工作区全部文本文件中搜索子串并返回 行号:内容",
                r#"{"type":"object","required":["pattern"]}"#,
            ),
            _ => (
                "fs.read",
                "读取工作区内的文本文件内容",
                r#"{"type":"object","required":["path"]}"#,
            ),
        };
        Ok(ToolDescriptor {
            name: n.into(),
            description: desc.into(),
            parameters_schema: schema.into(),
        })
    }

    async fn call(&self, arguments_json: String) -> Result<WitResult<ToolOutput, ToolError>> {
        if let Err(denied) = self.check_agent_origin() {
            return Ok(WitResult::Err(denied));
        }
        let args: serde_json::Value = match serde_json::from_str(&arguments_json) {
            Ok(v) => v,
            Err(e) => {
                return Ok(WitResult::Err(ToolError::InvalidArguments(format!(
                    "JSON 参数解析失败: {e}"
                ))))
            }
        };

        let tool_name = Self::current_tool_name();
        let res: std::result::Result<String, ToolError> = match tool_name.as_str() {
            "fs.read" | "" => {
                let Some(path_str) = args["path"].as_str() else {
                    return Ok(WitResult::Err(ToolError::InvalidArguments(
                        "缺少字符串参数 `path`".into(),
                    )));
                };
                match self.resolve_workspace_path(path_str) {
                    Ok(path) => std::fs::read_to_string(&path)
                        .map_err(|e| ToolError::Failed(format!("读取 `{path_str}` 失败: {e}"))),
                    Err(e) => Err(e),
                }
            }
            "fs.write" => {
                let Some(path_str) = args["path"].as_str() else {
                    return Ok(WitResult::Err(ToolError::InvalidArguments(
                        "缺少字符串参数 `path`".into(),
                    )));
                };
                let Some(content) = args["content"].as_str() else {
                    return Ok(WitResult::Err(ToolError::InvalidArguments(
                        "缺少字符串参数 `content`".into(),
                    )));
                };
                match self.resolve_workspace_path(path_str) {
                    Ok(path) => {
                        if let Some(parent) = path.parent() {
                            if let Err(e) = std::fs::create_dir_all(parent) {
                                return Ok(WitResult::Err(ToolError::Failed(format!(
                                    "创建父目录失败: {e}"
                                ))));
                            }
                        }
                        std::fs::write(&path, content)
                            .map(|()| format!("已写入 {} 字节到 {path_str}", content.len()))
                            .map_err(|e| ToolError::Failed(format!("写入 `{path_str}` 失败: {e}")))
                    }
                    Err(e) => Err(e),
                }
            }
            "fs.edit" => {
                let (Some(path_str), Some(old_text), Some(new_text)) = (
                    args["path"].as_str(),
                    args["old_text"].as_str(),
                    args["new_text"].as_str(),
                ) else {
                    return Ok(WitResult::Err(ToolError::InvalidArguments(
                        "fs.edit 需要 `path`、`old_text`、`new_text`".into(),
                    )));
                };
                match self.resolve_workspace_path(path_str) {
                    Ok(path) => match std::fs::read_to_string(&path) {
                        Ok(orig) => {
                            if !orig.contains(old_text) {
                                Err(ToolError::Failed(format!(
                                    "在 `{path_str}` 中未找到待替换文本 `{old_text}`"
                                )))
                            } else {
                                let updated = orig.replacen(old_text, new_text, 1);
                                std::fs::write(&path, &updated)
                                    .map(|()| format!("已更新 {path_str}"))
                                    .map_err(|e| ToolError::Failed(format!("写回失败: {e}")))
                            }
                        }
                        Err(e) => Err(ToolError::Failed(format!("读取 `{path_str}` 失败: {e}"))),
                    },
                    Err(e) => Err(e),
                }
            }
            "fs.grep" => {
                let Some(pattern) = args["pattern"].as_str() else {
                    return Ok(WitResult::Err(ToolError::InvalidArguments(
                        "缺少字符串参数 `pattern`".into(),
                    )));
                };
                let mut hits = Vec::new();
                match Self::grep_recursive(
                    &self.workspace_root,
                    &self.workspace_root,
                    pattern,
                    &mut hits,
                ) {
                    Ok(()) => {
                        hits.sort();
                        Ok(hits.join("\n"))
                    }
                    Err(e) => Err(ToolError::Failed(format!("搜索工作区失败: {e}"))),
                }
            }
            other => Err(ToolError::InvalidArguments(format!(
                "未知的文件工具 `{other}`"
            ))),
        };

        match res {
            Ok(content) => Ok(WitResult::Ok(ToolOutput {
                content,
                is_error: false,
            })),
            Err(err) => Ok(WitResult::Err(err)),
        }
    }
}

pub struct ZeroToolFsPlugin {
    server: ToolServer<FsToolsImpl>,
}

#[zpf_plugin]
#[zpf_sdk::async_trait]
impl Plugin for ZeroToolFsPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let config = ctx.config();
        let cfg: FsToolConfig = if config.is_empty() {
            FsToolConfig::default()
        } else {
            let text = std::str::from_utf8(config)
                .map_err(|e| Error::invalid_argument(format!("配置非 UTF-8: {e}")))?;
            toml::from_str(text)
                .map_err(|e| Error::invalid_argument(format!("解析 zero.tool.fs 配置失败: {e}")))?
        };
        let raw_root = cfg
            .workspace_root
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let workspace_root = raw_root
            .canonicalize()
            .map_err(|e| Error::invalid_argument(format!("workspace_root 无效: {e}")))?;

        let base = tool::register_attributes();
        for tool_name in ["fs.read", "fs.write", "fs.edit", "fs.grep"] {
            let attrs = [base[0], base[1], ("name", tool_name)];
            ctx.register(tool::INTERFACE, &attrs)?;
        }

        let imp = FsToolsImpl {
            workspace_root,
            require_agent_origin: cfg.require_agent_origin,
        };
        Ok(Self {
            server: tool::serve_tool(ctx, imp),
        })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        let meta = call.meta.clone();
        INBOUND_META.scope(meta, self.server.dispatch(call)).await
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        self.server.dispatch_stream(call, end).await
    }
}
