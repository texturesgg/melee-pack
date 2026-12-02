use std::fmt::Display;
use std::path::Path;

use tgg_hsd::safety::{FingerprintBundle, SafetyVerdict, check_archive, check_costume};

use crate::{EntryMode, Error, LoadedPack};

/// Per-entry MEP-1 cosmetic-safety verification result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryVerification {
    /// Target disc path (with leading `/`).
    pub disc_path: String,
    /// Relative file path inside the pack.
    pub file: String,
    /// Entry mode (`Replace` or `Patch`).
    pub mode: EntryMode,
    /// Fail-closed cosmetic-safety verdict.
    pub verdict: SafetyVerdict,
}

/// Pack-wide MEP-1 verification summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackVerification {
    /// Per-entry verdicts in manifest order.
    pub entries: Vec<EntryVerification>,
    /// Whether the manifest declares `"gameplay-override"` in `need`.
    pub needs_gameplay_override: bool,
}

impl PackVerification {
    /// Returns `true` only when every entry is proven `Cosmetic` and the pack
    /// does not require `gameplay-override`.
    #[must_use]
    pub fn is_cosmetic(&self) -> bool {
        !self.needs_gameplay_override
            && !self.entries.is_empty()
            && self.entries.iter().all(|e| e.verdict.is_cosmetic())
    }
}

/// Runs MEP-1 Tier A (costume) and falls back to Tier B (general archive)
/// against raw vanilla NTSC 1.02 bytes.
#[must_use]
pub fn verify_dat_against_vanilla(vanilla: &[u8], modded: &[u8]) -> SafetyVerdict {
    match check_costume(vanilla, modded) {
        SafetyVerdict::NotApplicable => check_archive(vanilla, modded),
        verdict => verdict,
    }
}

/// Verifies a single `.dat`/`.usd` file against an offline `.mep1` bundle.
#[must_use]
pub fn verify_dat_against_bundle(bundle: &FingerprintBundle, disc_path: &str, modded: &[u8]) -> SafetyVerdict {
    bundle.verify_file(disc_path, modded)
}

/// Verifies every entry in a [`LoadedPack`] against a caller-supplied vanilla
/// disc reader callback.
///
/// `read_vanilla` receives each entry's `disc_slot()` (e.g. `"PlFxNr.dat"`,
/// without leading `/`) and returns:
/// - `Ok(Some(bytes))` with the clean NTSC 1.02 base file bytes,
/// - `Ok(None)` if the slot does not exist on the clean disc (producing a
///   fail-closed `Gameplay` verdict for that entry), or
/// - `Err(err)` for fatal I/O / disc errors (propagated as [`Error::Reader`]).
pub fn verify_pack_with<F, E>(pack: &LoadedPack, mut read_vanilla: F) -> Result<PackVerification, Error>
where
    F: FnMut(&str) -> Result<Option<Vec<u8>>, E>,
    E: Display,
{
    let mut results = Vec::with_capacity(pack.manifest.entries.len());
    for entry in &pack.manifest.entries {
        let payload = pack
            .files
            .get(&entry.file)
            .ok_or_else(|| Error::MissingFile(entry.file.clone()))?;
        let vanilla = read_vanilla(entry.disc_slot()).map_err(|e| Error::Reader {
            disc_path: entry.disc_path.clone(),
            message: e.to_string(),
        })?;
        let verdict = match vanilla {
            None => SafetyVerdict::Gameplay {
                reason: "file not found on clean NTSC 1.02 disc".into(),
                path: Some(entry.disc_path.clone()),
            },
            Some(vanilla) => match entry.mode {
                EntryMode::Replace => verify_dat_against_vanilla(&vanilla, payload),
                EntryMode::Patch => {
                    verify_patch_entry(&vanilla, entry.base_sha256.as_deref(), payload, &entry.disc_path)
                }
            },
        };
        results.push(EntryVerification {
            disc_path: entry.disc_path.clone(),
            file: entry.file.clone(),
            mode: entry.mode,
            verdict,
        });
    }
    Ok(PackVerification {
        entries: results,
        needs_gameplay_override: pack.manifest.needs_gameplay_override(),
    })
}

/// Reconstructs the candidate file bytes for every entry in a [`LoadedPack`],
/// applying Zstd patches against a caller-supplied vanilla reader when
/// `mode == EntryMode::Patch`.
///
/// Returns `(disc_path, bytes)` pairs in manifest order.
pub fn materialize_pack_with<F, E>(pack: &LoadedPack, mut read_vanilla: F) -> Result<Vec<(String, Vec<u8>)>, Error>
where
    F: FnMut(&str) -> Result<Option<Vec<u8>>, E>,
    E: Display,
{
    let mut out = Vec::with_capacity(pack.manifest.entries.len());
    for entry in &pack.manifest.entries {
        let payload = pack
            .files
            .get(&entry.file)
            .ok_or_else(|| Error::MissingFile(entry.file.clone()))?;
        let bytes = match entry.mode {
            EntryMode::Replace => payload.clone(),
            EntryMode::Patch => {
                let base_sha256 = entry.base_sha256.as_deref().ok_or_else(|| {
                    Error::Manifest(format!(
                        "entry `{}` has mode `patch` without `base_sha256`",
                        entry.disc_path
                    ))
                })?;
                let vanilla = read_vanilla(entry.disc_slot())
                    .map_err(|e| Error::Reader {
                        disc_path: entry.disc_path.clone(),
                        message: e.to_string(),
                    })?
                    .ok_or_else(|| Error::MissingFile(entry.disc_path.clone()))?;
                apply_patch_payload(&vanilla, base_sha256, payload)?
            }
        };
        out.push((entry.disc_path.clone(), bytes));
    }
    Ok(out)
}

/// Verifies every entry in a [`LoadedPack`] against an offline `.mep1` bundle.
///
/// Entries with `mode == EntryMode::Patch` fail closed because an offline
/// fingerprint bundle does not contain the vanilla base bytes needed to
/// reconstruct and verify the patched file.
#[must_use]
pub fn verify_pack_against_bundle(bundle: &FingerprintBundle, pack: &LoadedPack) -> PackVerification {
    let mut results = Vec::with_capacity(pack.manifest.entries.len());
    for entry in &pack.manifest.entries {
        let verdict = match entry.mode {
            EntryMode::Patch => SafetyVerdict::Gameplay {
                reason:
                    "patch mode requires the clean NTSC 1.02 base file (cannot verify offline from .mep1 bundle alone)"
                        .into(),
                path: Some(entry.disc_path.clone()),
            },
            EntryMode::Replace => match pack.files.get(&entry.file) {
                Some(bytes) => bundle.verify_file(&entry.disc_path, bytes),
                None => SafetyVerdict::Gameplay {
                    reason: format!("missing file `{}`", entry.file),
                    path: Some(entry.disc_path.clone()),
                },
            },
        };
        results.push(EntryVerification {
            disc_path: entry.disc_path.clone(),
            file: entry.file.clone(),
            mode: entry.mode,
            verdict,
        });
    }
    PackVerification {
        entries: results,
        needs_gameplay_override: pack.manifest.needs_gameplay_override(),
    }
}

/// Loads a `.mep1` binary fingerprint bundle from disk.
pub fn load_bundle(path: &Path) -> Result<FingerprintBundle, Error> {
    let bytes = std::fs::read(path).map_err(|source| Error::Io {
        path: path.to_owned(),
        source,
    })?;
    FingerprintBundle::from_bytes(&bytes).map_err(|e| Error::Bundle(e.to_string()))
}

#[cfg(feature = "patch")]
fn verify_patch_entry(vanilla: &[u8], base_sha256: Option<&str>, payload: &[u8], disc_path: &str) -> SafetyVerdict {
    let Some(base_sha256) = base_sha256 else {
        return SafetyVerdict::Gameplay {
            reason: "patch entry missing base_sha256".into(),
            path: Some(disc_path.to_owned()),
        };
    };
    match crate::apply_zstd_patch(vanilla, base_sha256, payload) {
        Ok(reconstructed) => verify_dat_against_vanilla(vanilla, &reconstructed),
        Err(e) => SafetyVerdict::Gameplay {
            reason: e.to_string(),
            path: Some(disc_path.to_owned()),
        },
    }
}

#[cfg(not(feature = "patch"))]
fn verify_patch_entry(_vanilla: &[u8], _base_sha256: Option<&str>, _payload: &[u8], disc_path: &str) -> SafetyVerdict {
    SafetyVerdict::Gameplay {
        reason: "patch support disabled at compile time (enable `patch` feature)".into(),
        path: Some(disc_path.to_owned()),
    }
}

#[cfg(feature = "patch")]
fn apply_patch_payload(vanilla: &[u8], base_sha256: &str, payload: &[u8]) -> Result<Vec<u8>, Error> {
    crate::apply_zstd_patch(vanilla, base_sha256, payload)
}

#[cfg(not(feature = "patch"))]
fn apply_patch_payload(_vanilla: &[u8], _base_sha256: &str, _payload: &[u8]) -> Result<Vec<u8>, Error> {
    Err(Error::Patch(
        "patch support disabled at compile time (enable `patch` feature)".into(),
    ))
}
