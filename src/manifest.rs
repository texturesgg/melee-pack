use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::Error;

/// Required `schema` string in a MEP-1 `pack.json`.
pub const SCHEMA: &str = "mep.asset-pack/1";
/// Manifest filename at the root of a MEP-1 pack directory or `.zip`.
pub const MANIFEST_FILE: &str = "pack.json";

/// Capability keys understood by this implementation. Unknown keys fail closed.
pub const KNOWN_NEEDS: &[&str] = &["gameplay-override", "extended-slots", "hd-textures"];

/// How an entry applies to its target `disc_path`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryMode {
    /// Whole-file `.dat` / `.usd` replacement.
    Replace,
    /// Single RFC 8878 Zstandard patch compressed with the verified vanilla base
    /// file (`base_sha256`) as a raw-content prefix dictionary.
    Patch,
}

/// One asset override entry in `pack.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackEntry {
    /// Target disc path with leading slash, e.g. `"/PlFxNr.dat"`.
    pub disc_path: String,
    /// Explicit application mode (`"replace"` or `"patch"`).
    pub mode: EntryMode,
    /// Relative POSIX path inside the pack, e.g. `"files/PlFxNr.dat"` or `"files/PlFxNr.dat.zst"`.
    pub file: String,
    /// Optional lowercase hex SHA-256 of `file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Required lowercase hex SHA-256 of the vanilla base file when `mode == Patch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha256: Option<String>,
}

impl PackEntry {
    /// Returns the disc slot path without its leading `/` (e.g. `"PlFxNr.dat"`).
    #[must_use]
    pub fn disc_slot(&self) -> &str {
        self.disc_path.trim_start_matches('/')
    }
}

/// MEP-1 `pack.json` manifest targeting NTSC 1.02 Melee (`GALE01` rev 2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetPackManifest {
    /// Schema identifier; MUST equal [`SCHEMA`] (`"mep.asset-pack/1"`).
    pub schema: String,
    /// Lowercase ASCII pack identifier (`[a-z0-9._-]`, starting with alphanumeric, max 128 bytes).
    pub id: String,
    /// Semantic version of the pack.
    pub version: semver::Version,
    /// Non-empty human-readable pack name.
    pub name: String,
    /// Non-empty list of non-empty author names.
    pub authors: Vec<String>,
    /// Optional capability keys; unknown keys cause readers to fail closed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub need: Vec<String>,
    /// Non-empty list of disc file entries.
    pub entries: Vec<PackEntry>,
    /// Optional map from preview role (e.g. `"csp"`, `"stock"`, `"thumb_wii"`) to relative image path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub previews: BTreeMap<String, String>,
}

impl AssetPackManifest {
    /// Parses and validates a `pack.json` manifest from UTF-8 JSON bytes.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, Error> {
        let manifest: Self = serde_json::from_slice(bytes).map_err(|e| Error::Manifest(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validates every structural, path-safety, and capability invariant (fail-closed).
    pub fn validate(&self) -> Result<(), Error> {
        if self.schema != SCHEMA {
            return Err(Error::Manifest(format!(
                "expected schema `{SCHEMA}`, got `{}`",
                self.schema
            )));
        }
        if !is_valid_pack_id(&self.id) {
            return Err(Error::Manifest(format!(
                "invalid pack id `{}` (expected lowercase ASCII [a-z0-9._-], starting with alphanumeric)",
                self.id
            )));
        }
        if self.name.trim().is_empty() {
            return Err(Error::Manifest("pack `name` must not be empty".into()));
        }
        if self.authors.is_empty() || self.authors.iter().any(|a| a.trim().is_empty()) {
            return Err(Error::Manifest(
                "pack `authors` must contain at least one non-empty author".into(),
            ));
        }
        for cap in &self.need {
            if !KNOWN_NEEDS.contains(&cap.as_str()) {
                return Err(Error::UnknownNeed(cap.clone()));
            }
        }
        if self.entries.is_empty() {
            return Err(Error::Manifest("pack `entries` must contain at least one entry".into()));
        }

        let mut seen_disc_paths = HashSet::new();
        for entry in &self.entries {
            validate_disc_path(&entry.disc_path)?;
            let key = entry.disc_path.to_ascii_lowercase();
            if !seen_disc_paths.insert(key) {
                return Err(Error::Manifest(format!(
                    "duplicate disc_path `{}` in entries",
                    entry.disc_path
                )));
            }
            validate_rel_path(&entry.file)?;
            if let Some(hash) = &entry.sha256 {
                validate_sha256_hex(hash, "sha256")?;
            }
            match entry.mode {
                EntryMode::Replace => {
                    if let Some(base) = &entry.base_sha256 {
                        validate_sha256_hex(base, "base_sha256")?;
                    }
                }
                EntryMode::Patch => {
                    let Some(base) = &entry.base_sha256 else {
                        return Err(Error::Manifest(format!(
                            "entry `{}` has mode `patch` without `base_sha256`",
                            entry.disc_path
                        )));
                    };
                    validate_sha256_hex(base, "base_sha256")?;
                }
            }
        }

        for (role, rel) in &self.previews {
            if role.trim().is_empty() {
                return Err(Error::Manifest("preview role must not be empty".into()));
            }
            validate_rel_path(rel)?;
        }

        Ok(())
    }

    /// Returns `true` if `"gameplay-override"` is listed in `need`.
    #[must_use]
    pub fn needs_gameplay_override(&self) -> bool {
        self.need.iter().any(|k| k == "gameplay-override")
    }
}

pub(crate) fn validate_sha256_hex(hex: &str, field: &str) -> Result<(), Error> {
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(Error::Manifest(format!(
            "`{field}` must be 64 lowercase hex characters"
        )));
    }
    Ok(())
}

fn is_valid_pack_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && !id.contains("..")
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_disc_path(path: &str) -> Result<(), Error> {
    let Some(rest) = path.strip_prefix('/') else {
        return Err(Error::Manifest(format!("disc_path `{path}` must start with `/`")));
    };
    validate_rel_path(rest)
}

fn validate_rel_path(path: &str) -> Result<(), Error> {
    if path.is_empty() || path.starts_with('/') || path.contains('\\') || path.contains('\0') || path.contains(':') {
        return Err(Error::UnsafePath(path.to_owned()));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Error::UnsafePath(path.to_owned()));
        }
    }
    Ok(())
}
