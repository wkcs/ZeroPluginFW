use zpf_sdk::prelude::*;

struct Echo<T>(T);

#[zpf_plugin]
#[async_trait::async_trait]
impl<T: Send + Sync + 'static> Plugin for Echo<T> {
    async fn init(_ctx: &HostContext) -> Result<Self> {
        unimplemented!()
    }
    async fn invoke(&self, _call: Call) -> Result<Reply> {
        unimplemented!()
    }
}

fn main() {}
