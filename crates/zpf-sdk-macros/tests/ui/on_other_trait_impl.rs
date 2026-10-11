use zpf_sdk::prelude::*;

struct Echo;

#[zpf_plugin]
impl Drop for Echo {
    fn drop(&mut self) {}
}

fn main() {}
