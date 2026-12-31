//! `zpf-installer`：ZeroPluginFW v2 开放生态安全安装管线。

pub mod error;
pub mod spec;

pub use error::{InstallError, Result};
pub use spec::InstallSpec;
