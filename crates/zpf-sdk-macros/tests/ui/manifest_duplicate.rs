use zpf_sdk::prelude::*;

struct Echo;

#[zpf_plugin(manifest = "a.toml", manifest = "b.toml")]
#[async_trait::async_trait]
impl Plugin for Echo {
    async fn init(_ctx: &HostContext) -> Result<Self> {
        Ok(Echo)
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        Ok(Reply::new(call.payload, call.codec))
    }
}

fn main() {}
