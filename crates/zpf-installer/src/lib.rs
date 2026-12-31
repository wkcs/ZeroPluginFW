//! `zpf-installer`：ZeroPluginFW v2 开放生态安全安装管线。

pub mod archive;
pub mod error;
pub mod http;
pub mod lockfile;
pub mod source_cargo;
pub mod source_npm;
pub mod spec;
pub mod staging;

pub use error::{InstallError, Result};
pub use spec::InstallSpec;
