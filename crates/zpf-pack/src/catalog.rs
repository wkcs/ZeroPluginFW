//! 签名目录清单 `catalog.toml` 的结构、从 `.zpk` 目录自动构建、签署与验签（06 章第 5.3 & 6 节）。

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;

use semver::Version;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zpf_kernel::ids::validate_publisher;
use zpf_kernel::manifest::{DepSpec, LoaderKind, Manifest, Provide, Require};

use crate::archive::UnpackLimits;
use crate::error::{PackError, Result};
use crate::keys::{catalog_signing_message, verify_ed25519, Signer};
use crate::trust::{KeyStatement, TrustLevel, TrustStore};
use crate::verify_and_unpack_zpk;

pub const SUPPORTED_CATALOG_VERSION: u32 = 1;

/// 目录清单中的单个 `provides` 项：兼容紧凑字符串 `"ns.pkg/iface@1.0.0"` 与完整表 `{ interface = "...", attributes = {...} }`。
#[derive(Debug, Clone)]
pub struct CatalogProvide(pub Provide);

impl Serialize for CatalogProvide {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        if self.0.attributes.is_empty() {
            serializer.serialize_str(&self.0.interface)
        } else {
            #[derive(Serialize)]
            struct FullProvide<'a> {
                interface: &'a str,
                attributes: &'a BTreeMap<String, String>,
            }
            FullProvide {
                interface: &self.0.interface,
                attributes: &self.0.attributes,
            }
            .serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for CatalogProvide {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct CatalogProvideVisitor;

        impl<'de> Visitor<'de> for CatalogProvideVisitor {
            type Value = CatalogProvide;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("接口标识字符串或 `{ interface, attributes }` 表")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                Ok(CatalogProvide(Provide {
                    interface: v.to_string(),
                    attributes: BTreeMap::new(),
                }))
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let p = Provide::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(CatalogProvide(p))
            }
        }

        deserializer.deserialize_any(CatalogProvideVisitor)
    }
}

/// 目录清单中的可序列化依赖表项（将 `DepSpec` 还原回 TOML 值以便写出 `catalog.toml`）。
fn serialize_dep_map<S: Serializer>(
    deps: &BTreeMap<String, DepSpec>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let mut map = serializer.serialize_map(Some(deps.len()))?;
    for (k, spec) in deps {
        match spec {
            DepSpec::Simple(req) => map.serialize_entry(k, &req.to_string())?,
            DepSpec::Detailed(d) => {
                #[derive(Serialize)]
                struct OutDetail<'a> {
                    version: String,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    publisher: &'a Option<String>,
                    #[serde(skip_serializing_if = "is_false")]
                    optional: bool,
                }
                map.serialize_entry(
                    k,
                    &OutDetail {
                        version: d.version.to_string(),
                        publisher: &d.publisher,
                        optional: d.optional,
                    },
                )?;
            }
        }
    }
    map.end()
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn serialize_loader<S: Serializer>(
    loader: &LoaderKind,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(loader.as_str())
}

fn serialize_requires<S: Serializer>(
    reqs: &[Require],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct OutReq<'a> {
        interface: &'a str,
        cardinality: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        min: Option<u32>,
        when: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        selector: &'a Option<String>,
        #[serde(skip_serializing_if = "is_false")]
        optional: bool,
    }
    let items: Vec<OutReq<'_>> = reqs
        .iter()
        .map(|r| OutReq {
            interface: &r.interface,
            cardinality: match r.cardinality {
                zpf_kernel::manifest::Cardinality::One => "one",
                zpf_kernel::manifest::Cardinality::Many => "many",
            },
            min: r.min,
            when: match r.when {
                zpf_kernel::manifest::When::Start => "start",
                zpf_kernel::manifest::When::Lazy => "lazy",
            },
            selector: &r.selector,
            optional: r.optional,
        })
        .collect();
    items.serialize(serializer)
}

/// 目录清单中的单个包条目（06 章第 5.3 节）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub name: String,
    pub publisher: String,
    /// 清单中定义的可选发布者别名表（当 `contracts` / `dependencies` 使用别名引用时保留）。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub publishers: BTreeMap<String, String>,
    pub version: Version,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_version: Option<Version>,
    #[serde(serialize_with = "serialize_loader")]
    pub loader: LoaderKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    #[serde(default)]
    pub provides: Vec<CatalogProvide>,
    #[serde(default, serialize_with = "serialize_requires")]
    pub requires: Vec<Require>,
    #[serde(default, serialize_with = "serialize_dep_map")]
    pub contracts: BTreeMap<String, DepSpec>,
    #[serde(default, serialize_with = "serialize_dep_map")]
    pub dependencies: BTreeMap<String, DepSpec>,
    pub hash: String,
    pub locator: String,
    #[serde(default)]
    pub yanked: bool,
}

impl CatalogEntry {
    pub fn dep_publisher(&self, spec: &DepSpec) -> String {
        match spec.publisher() {
            None => self.publisher.clone(),
            Some(p) => self
                .publishers
                .get(p)
                .cloned()
                .unwrap_or_else(|| p.to_string()),
        }
    }
}

/// 顶层 `catalog.toml` 结构。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
    pub version: u32,
    pub maintainer: String,
    pub generated_at: String,
    #[serde(rename = "entry", default)]
    pub entries: Vec<CatalogEntry>,
    #[serde(rename = "statement", default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<KeyStatement>,
}

/// `.sig` 目录清单签名文件格式。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogSigFile {
    pub maintainer: String,
    pub sig: String,
    pub signed_at: String,
}

impl Catalog {
    pub fn parse(raw: &str) -> Result<Self> {
        let cat: Self = toml::from_str(raw)
            .map_err(|e| PackError::Validation(format!("解析 `catalog.toml` 失败: {e}")))?;
        if cat.version != SUPPORTED_CATALOG_VERSION {
            return Err(PackError::Validation(format!(
                "不支持的目录清单版本 {}（期望 {}）",
                cat.version, SUPPORTED_CATALOG_VERSION
            )));
        }
        validate_publisher(&cat.maintainer).map_err(|e| {
            PackError::Validation(format!("无效的维护者公钥 `{}`: {e}", cat.maintainer))
        })?;
        for entry in &cat.entries {
            validate_publisher(&entry.publisher).map_err(|e| {
                PackError::Validation(format!("条目 `{}` 发布者公钥无效: {e}", entry.name))
            })?;
        }
        Ok(cat)
    }

    pub fn to_toml_string(&self) -> String {
        toml::to_string_pretty(self).expect("Catalog 序列化不应失败")
    }

    /// 扫描目录中的全部 `.zpk` 包，执行解包校验并提取元数据生成确定性的 [`Catalog`]。
    pub fn build_from_zpk_dir(
        dir: &Path,
        maintainer: &str,
        generated_at: &str,
        locator_prefix: Option<&str>,
    ) -> Result<Self> {
        validate_publisher(maintainer)
            .map_err(|e| PackError::Validation(format!("维护者公钥无效: {e}")))?;
        let rd = fs::read_dir(dir).map_err(|source| PackError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let mut zpk_files = Vec::new();
        for item in rd {
            let entry = item.map_err(|source| PackError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
            let path = entry.path();
            if path.is_file() && path.extension().is_some_and(|e| e == "zpk") {
                zpk_files.push(path);
            }
        }
        zpk_files.sort();

        let mut entries = Vec::new();
        let tmp = tempfile::tempdir().map_err(|source| PackError::Io {
            path: dir.to_path_buf(),
            source,
        })?;

        for (idx, zpk_path) in zpk_files.iter().enumerate() {
            let bytes = fs::read(zpk_path).map_err(|source| PackError::Io {
                path: zpk_path.clone(),
                source,
            })?;
            let unpack_dir = tmp.path().join(format!("pkg_{idx}"));
            let verified =
                verify_and_unpack_zpk(&bytes, &unpack_dir, &UnpackLimits::default(), None)?;
            let m: &Manifest = &verified.manifest;
            let contract_version = extract_unpacked_contract_version(&unpack_dir, m);

            let file_name = zpk_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let locator = match locator_prefix {
                Some(prefix) => format!("{}/{file_name}", prefix.trim_end_matches('/')),
                None => file_name,
            };

            entries.push(CatalogEntry {
                name: m.plugin.name.clone(),
                publisher: m.plugin.publisher.clone(),
                publishers: m.publishers.clone(),
                version: m.plugin.version.clone(),
                contract_version,
                loader: m.runtime.loader,
                targets: m.runtime.native.targets.keys().cloned().collect(),
                provides: m.provides.iter().cloned().map(CatalogProvide).collect(),
                requires: m.requires.clone(),
                contracts: m.contracts.clone(),
                dependencies: m.dependencies.clone(),
                hash: verified.pkg_hash,
                locator,
                yanked: false,
            });
        }

        entries.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.publisher.cmp(&b.publisher))
                .then_with(|| a.version.cmp(&b.version))
        });

        Ok(Self {
            version: SUPPORTED_CATALOG_VERSION,
            maintainer: maintainer.to_string(),
            generated_at: generated_at.to_string(),
            entries,
            statements: Vec::new(),
        })
    }
}

fn extract_unpacked_contract_version(unpack_dir: &Path, manifest: &Manifest) -> Option<Version> {
    let sec = manifest.contract.as_ref()?;
    let cdir = unpack_dir.join("contracts");
    if let Ok(c) = zpf_contract::parse_dir(&cdir) {
        if let Some(p) = c
            .packages
            .iter()
            .find(|p| p.name == sec.wit_package)
            .or_else(|| c.packages.last())
        {
            return Some(p.version.clone());
        }
    }
    Some(manifest.plugin.version.clone())
}

/// 为 `catalog.toml` 原始字节生成 `.sig` 签名文件内容。
pub fn sign_catalog_bytes(
    catalog_bytes: &[u8],
    signer: &dyn Signer,
    signed_at: &str,
) -> Result<String> {
    let raw_str = std::str::from_utf8(catalog_bytes)
        .map_err(|_| PackError::Validation("`catalog.toml` 必须是有效 UTF-8".to_string()))?;
    let cat = Catalog::parse(raw_str)?;
    let msg = catalog_signing_message(catalog_bytes);
    let (pubkey, sig) = signer.sign(&msg)?;
    if pubkey != cat.maintainer {
        return Err(PackError::Signature(format!(
            "签名密钥 `{pubkey}` 与目录清单声明的 maintainer `{}` 不一致",
            cat.maintainer
        )));
    }
    let sig_file = CatalogSigFile {
        maintainer: pubkey,
        sig,
        signed_at: signed_at.to_string(),
    };
    Ok(toml::to_string_pretty(&sig_file).expect("CatalogSigFile 序列化不应失败"))
}

/// 校验 `catalog.toml` 及其 `.sig` 签名，并在提供 `trust_store` 时验证维护者至少具备 `catalog` 级别信任。
pub fn verify_catalog_bytes(
    catalog_bytes: &[u8],
    sig_raw: &str,
    trust_store: Option<&TrustStore>,
) -> Result<(Catalog, Option<TrustLevel>)> {
    let raw_str = std::str::from_utf8(catalog_bytes)
        .map_err(|_| PackError::Validation("`catalog.toml` 必须是有效 UTF-8".to_string()))?;
    let cat = Catalog::parse(raw_str)?;

    let (signer_key, sig_b64) = if sig_raw.trim_start().starts_with("base64:") {
        (cat.maintainer.clone(), sig_raw.trim().to_string())
    } else {
        let parsed: CatalogSigFile = toml::from_str(sig_raw)
            .map_err(|e| PackError::Signature(format!("解析目录清单 `.sig` 失败: {e}")))?;
        (parsed.maintainer, parsed.sig)
    };

    if signer_key != cat.maintainer {
        return Err(PackError::Signature(format!(
            "`.sig` 签名公钥 `{signer_key}` 与 `catalog.toml` 的 maintainer `{}` 不一致",
            cat.maintainer
        )));
    }
    let msg = catalog_signing_message(catalog_bytes);
    verify_ed25519(&cat.maintainer, &msg, &sig_b64)?;

    let eff = match trust_store {
        Some(store) => Some(store.verify_catalog_maintainer(&cat.maintainer)?),
        None => None,
    };
    Ok((cat, eff))
}
