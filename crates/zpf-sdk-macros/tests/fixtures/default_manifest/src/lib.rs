//! 测试夹具：一个使用 `#[zpf_plugin]`（默认清单路径）的真实 crate。
//!
//! 它被 `zpf-sdk-macros` 的集成测试依赖，用来证明两个带宏的 crate 静态链接进同一个可执行文件时不冲突。

use zpf_sdk::prelude::*;

/// 夹具插件：原样回显。
pub struct Fixture;

#[zpf_plugin]
#[async_trait::async_trait]
impl Plugin for Fixture {
    async fn init(_ctx: &HostContext) -> Result<Self> {
        Ok(Fixture)
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        Ok(Reply::new(call.payload, call.codec))
    }
}
