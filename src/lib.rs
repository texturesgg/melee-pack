//! Clean-room reference implementation of **MEP-1 (Melee Asset Packs & Cosmetic Safety)**
//! targeting NTSC 1.02 *Super Smash Bros. Melee* (`GALE01` rev 2).
//!
//! `melee-pack` provides:
//! - Strict, fail-closed [`AssetPackManifest`] (`pack.json`, schema `mep.asset-pack/1`)
//!   parsing and validation.
//! - Directory and `.zip` asset pack loading/writing with zip-slip and zip-bomb bounds
//!   (feature `zip`, enabled by default).
//! - Clean-room RFC 8878 Zstandard raw-prefix dictionary patches (`mode: "patch"`,
//!   wire-compatible with `zstd --patch-from`) with hard memory and single-frame limits
//!   (feature `patch`, enabled by default).
//! - Host-agnostic cosmetic-safety verification via [`tgg_hsd::safety`] against either a
//!   caller-supplied vanilla-file reader callback or an offline `.mep1`
//!   [`FingerprintBundle`].
//! - Optional C99/C++17 FFI bindings (`c-api` feature, single source of truth for
//!   `bindings/c` and Rust-bundling hosts via [`export_c_api!`]).
//!
//! Compile with `--no-default-features` for a pure-Rust, `wasm32-unknown-unknown`-compatible
//! core (manifest validation, RFC 8878 frame header checks, and offline `.mep1` verification).

#![cfg_attr(not(feature = "c-api"), forbid(unsafe_code))]

/// Optional C99/C++17 FFI bindings (`c-api` feature).
#[cfg(feature = "c-api")]
pub mod ffi;
#[forbid(unsafe_code)]
mod manifest;
#[forbid(unsafe_code)]
mod pack;
#[forbid(unsafe_code)]
mod patch;
#[forbid(unsafe_code)]
mod verify;

use std::fmt::Write as _;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

#[cfg(feature = "c-api")]
pub use ffi::C_HEADER;
pub use manifest::{AssetPackManifest, EntryMode, KNOWN_NEEDS, MANIFEST_FILE, PackEntry, SCHEMA};
pub use pack::{LoadedPack, MAX_ENTRY_BYTES, MAX_MANIFEST_BYTES, MAX_PACK_BYTES};
#[cfg(feature = "zip")]
pub use pack::{
    is_pack_path, load_pack, load_pack_dir, load_pack_zip, load_pack_zip_reader, write_pack_zip,
    write_pack_zip_to_writer,
};
pub use patch::{MAX_PATCH_WINDOW_BYTES, MAX_PATCH_WINDOW_LOG, validate_zstd_patch_header};
#[cfg(feature = "patch")]
pub use patch::{apply_zstd_patch, create_zstd_patch};
pub use tgg_hsd::safety::{FingerprintBundle, SafetyVerdict};
pub use verify::{
    EntryVerification, PackVerification, load_bundle, materialize_pack_with, verify_dat_against_bundle,
    verify_dat_against_vanilla, verify_pack_against_bundle, verify_pack_with,
};

/// Error reading, validating, patching, writing, or verifying a MEP-1 asset pack.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Underlying filesystem or stream I/O error.
    #[error("I/O error on {path}: {source}")]
    Io {
        /// Path or logical label associated with the I/O operation.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Malformed or unreadable `.zip` archive.
    #[cfg(feature = "zip")]
    #[error("invalid MEP-1 pack zip {path}: {source}")]
    Zip {
        /// Path or logical label of the zip archive.
        path: PathBuf,
        /// Underlying zip error.
        #[source]
        source: zip::result::ZipError,
    },
    /// Structurally invalid `pack.json` manifest.
    #[error("invalid MEP-1 pack.json: {0}")]
    Manifest(String),
    /// Manifest declared a capability key in `need` that this reader does not understand.
    #[error("unsupported MEP-1 capability key `{0}` (this reader fails closed on unknown `need` keys)")]
    UnknownNeed(String),
    /// Unsafe path (absolute, traversal, backslash, colon, or NUL) in `pack.json`.
    #[error("unsafe path `{0}` in MEP-1 pack")]
    UnsafePath(String),
    /// File referenced by `pack.json` was missing from the pack.
    #[error("missing file `{0}` referenced by pack.json")]
    MissingFile(String),
    /// File or pack exceeded MEP-1 size limits.
    #[error("file `{0}` exceeds MEP-1 size budget")]
    SizeLimit(String),
    /// Declared SHA-256 did not match actual bytes.
    #[error("SHA-256 mismatch for `{file}`: expected {expected}, got {actual}")]
    ChecksumMismatch {
        /// Logical file label (`"base"` or entry path).
        file: String,
        /// Declared lowercase hex SHA-256.
        expected: String,
        /// Actual lowercase hex SHA-256.
        actual: String,
    },
    /// Malformed `.mep1` fingerprint bundle.
    #[error("invalid .mep1 fingerprint bundle: {0}")]
    Bundle(String),
    /// Malformed, unsafe, or unsupported MEP-1 Zstd patch.
    #[error("invalid MEP-1 patch: {0}")]
    Patch(String),
    /// Error returned by a caller-supplied vanilla-file reader callback.
    #[error("vanilla reader error for `{disc_path}`: {message}")]
    Reader {
        /// Disc path requested from the vanilla reader.
        disc_path: String,
        /// Error description returned by the caller.
        message: String,
    },
}

/// Computes the lowercase 64-character hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
