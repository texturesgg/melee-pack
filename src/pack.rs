use std::collections::BTreeMap;
#[cfg(feature = "zip")]
use std::fs::File;
#[cfg(feature = "zip")]
use std::io::{Read, Seek, Write};
#[cfg(feature = "zip")]
use std::path::{Path, PathBuf};

#[cfg(feature = "zip")]
use zip::write::SimpleFileOptions;
#[cfg(feature = "zip")]
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::AssetPackManifest;
#[cfg(feature = "zip")]
use crate::{Error, MANIFEST_FILE};

/// Maximum `pack.json` size accepted by bounded loaders (1 MiB).
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Maximum uncompressed size per entry file or reconstructed patch output (64 MiB).
pub const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum total uncompressed size across an entire loaded pack (256 MiB).
pub const MAX_PACK_BYTES: u64 = 256 * 1024 * 1024;

/// A loaded and structurally validated MEP-1 asset pack (in-memory entry payloads).
#[derive(Clone, Debug)]
pub struct LoadedPack {
    /// Validated `pack.json` manifest.
    pub manifest: AssetPackManifest,
    /// Map from `entry.file` relative path to verified raw bytes.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Map from preview role to raw image bytes.
    pub previews: BTreeMap<String, Vec<u8>>,
}

/// Returns `true` when `path` looks like a MEP-1 asset pack (a directory
/// containing `pack.json`, or a `.zip` file).
#[cfg(feature = "zip")]
#[must_use]
pub fn is_pack_path(path: &Path) -> bool {
    if path.is_dir() {
        path.join(MANIFEST_FILE).is_file()
    } else {
        path.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
    }
}

/// Loads and validates a MEP-1 asset pack from a directory or `.zip` archive.
#[cfg(feature = "zip")]
pub fn load_pack(path: &Path) -> Result<LoadedPack, Error> {
    if path.is_dir() {
        load_pack_dir(path)
    } else {
        load_pack_zip(path)
    }
}

/// Loads and validates a MEP-1 asset pack from an unpacked directory containing `pack.json`.
#[cfg(feature = "zip")]
pub fn load_pack_dir(dir: &Path) -> Result<LoadedPack, Error> {
    let manifest_path = dir.join(MANIFEST_FILE);
    let manifest_bytes = read_file_bounded(&manifest_path, MAX_MANIFEST_BYTES, MANIFEST_FILE)?;
    let manifest = AssetPackManifest::from_json_slice(&manifest_bytes)?;

    let mut total_bytes = manifest_bytes.len() as u64;
    let mut files = BTreeMap::new();
    for entry in &manifest.entries {
        let full = dir.join(&entry.file);
        if !full.is_file() {
            return Err(Error::MissingFile(entry.file.clone()));
        }
        let bytes = read_file_bounded(&full, MAX_ENTRY_BYTES, &entry.file)?;
        total_bytes = total_bytes
            .checked_add(bytes.len() as u64)
            .filter(|&n| n <= MAX_PACK_BYTES)
            .ok_or_else(|| Error::SizeLimit(entry.file.clone()))?;
        verify_optional_sha256(&entry.file, &bytes, entry.sha256.as_deref())?;
        files.insert(entry.file.clone(), bytes);
    }

    let mut previews = BTreeMap::new();
    for (role, rel) in &manifest.previews {
        let full = dir.join(rel);
        if !full.is_file() {
            return Err(Error::MissingFile(rel.clone()));
        }
        let bytes = read_file_bounded(&full, MAX_ENTRY_BYTES, rel)?;
        total_bytes = total_bytes
            .checked_add(bytes.len() as u64)
            .filter(|&n| n <= MAX_PACK_BYTES)
            .ok_or_else(|| Error::SizeLimit(rel.clone()))?;
        previews.insert(role.clone(), bytes);
    }

    Ok(LoadedPack {
        manifest,
        files,
        previews,
    })
}

/// Loads and validates a MEP-1 `.zip` asset pack from disk.
#[cfg(feature = "zip")]
pub fn load_pack_zip(zip_path: &Path) -> Result<LoadedPack, Error> {
    let file = File::open(zip_path).map_err(|source| Error::Io {
        path: zip_path.to_owned(),
        source,
    })?;
    load_pack_zip_reader(file, zip_path)
}

/// Loads and validates a MEP-1 `.zip` asset pack from any seekable reader.
#[cfg(feature = "zip")]
pub fn load_pack_zip_reader<R: Read + Seek>(reader: R, label: &Path) -> Result<LoadedPack, Error> {
    let mut archive = ZipArchive::new(reader).map_err(|source| Error::Zip {
        path: label.to_owned(),
        source,
    })?;

    let manifest_bytes = read_zip_entry_bounded(&mut archive, label, MANIFEST_FILE, MAX_MANIFEST_BYTES)?;
    let manifest = AssetPackManifest::from_json_slice(&manifest_bytes)?;

    let mut total_bytes = manifest_bytes.len() as u64;
    let mut files = BTreeMap::new();
    for entry in &manifest.entries {
        let bytes = read_zip_entry_bounded(&mut archive, label, &entry.file, MAX_ENTRY_BYTES)?;
        total_bytes = total_bytes
            .checked_add(bytes.len() as u64)
            .filter(|&n| n <= MAX_PACK_BYTES)
            .ok_or_else(|| Error::SizeLimit(entry.file.clone()))?;
        verify_optional_sha256(&entry.file, &bytes, entry.sha256.as_deref())?;
        files.insert(entry.file.clone(), bytes);
    }

    let mut previews = BTreeMap::new();
    for (role, rel) in &manifest.previews {
        let bytes = read_zip_entry_bounded(&mut archive, label, rel, MAX_ENTRY_BYTES)?;
        total_bytes = total_bytes
            .checked_add(bytes.len() as u64)
            .filter(|&n| n <= MAX_PACK_BYTES)
            .ok_or_else(|| Error::SizeLimit(rel.clone()))?;
        previews.insert(role.clone(), bytes);
    }

    Ok(LoadedPack {
        manifest,
        files,
        previews,
    })
}

/// Atomically writes a validated MEP-1 `.zip` asset pack to `out_path`,
/// populating missing `sha256` hashes on entries before serialization.
#[cfg(feature = "zip")]
pub fn write_pack_zip(
    manifest: &AssetPackManifest,
    files: &BTreeMap<String, Vec<u8>>,
    previews: &BTreeMap<String, Vec<u8>>,
    out_path: &Path,
) -> Result<AssetPackManifest, Error> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| Error::Io {
            path: parent.to_owned(),
            source,
        })?;
    }

    let staging = out_path.with_extension("zip.new");
    let file = File::create(&staging).map_err(|source| Error::Io {
        path: staging.clone(),
        source,
    })?;
    let normalized = write_pack_zip_to_writer(manifest, files, previews, file, &staging)?;
    std::fs::rename(&staging, out_path).map_err(|source| Error::Io {
        path: out_path.to_owned(),
        source,
    })?;
    Ok(normalized)
}

/// Writes a validated MEP-1 `.zip` asset pack to any seekable writer,
/// populating missing `sha256` hashes on entries before serialization.
#[cfg(feature = "zip")]
pub fn write_pack_zip_to_writer<W: Write + Seek>(
    manifest: &AssetPackManifest,
    files: &BTreeMap<String, Vec<u8>>,
    previews: &BTreeMap<String, Vec<u8>>,
    writer: W,
    label: &Path,
) -> Result<AssetPackManifest, Error> {
    let mut normalized = manifest.clone();
    for entry in &mut normalized.entries {
        let bytes = files
            .get(&entry.file)
            .ok_or_else(|| Error::MissingFile(entry.file.clone()))?;
        let computed = crate::sha256_hex(bytes);
        if let Some(expected) = &entry.sha256
            && expected != &computed
        {
            return Err(Error::ChecksumMismatch {
                file: entry.file.clone(),
                expected: expected.clone(),
                actual: computed,
            });
        }
        entry.sha256 = Some(computed);
    }
    for rel in normalized.previews.values() {
        if !previews.contains_key(rel) {
            return Err(Error::MissingFile(rel.clone()));
        }
    }
    normalized.validate()?;

    let mut zip_writer = ZipWriter::new(writer);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    let mut json = serde_json::to_string_pretty(&normalized).map_err(|e| Error::Manifest(e.to_string()))?;
    json.push('\n');
    zip_writer
        .start_file(MANIFEST_FILE, opts)
        .map_err(|source| Error::Zip {
            path: label.to_owned(),
            source,
        })?;
    zip_writer.write_all(json.as_bytes()).map_err(|source| Error::Io {
        path: label.to_owned(),
        source,
    })?;

    for (rel, bytes) in files {
        zip_writer.start_file(rel, opts).map_err(|source| Error::Zip {
            path: label.to_owned(),
            source,
        })?;
        zip_writer.write_all(bytes).map_err(|source| Error::Io {
            path: label.to_owned(),
            source,
        })?;
    }
    for (rel, bytes) in previews {
        zip_writer.start_file(rel, opts).map_err(|source| Error::Zip {
            path: label.to_owned(),
            source,
        })?;
        zip_writer.write_all(bytes).map_err(|source| Error::Io {
            path: label.to_owned(),
            source,
        })?;
    }
    zip_writer.finish().map_err(|source| Error::Zip {
        path: label.to_owned(),
        source,
    })?;
    Ok(normalized)
}

#[cfg(feature = "zip")]
fn read_file_bounded(path: &Path, limit: u64, label: &str) -> Result<Vec<u8>, Error> {
    let file = File::open(path).map_err(|source| Error::Io {
        path: path.to_owned(),
        source,
    })?;
    let mut buf = Vec::new();
    let read = file
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|source| Error::Io {
            path: path.to_owned(),
            source,
        })?;
    if read as u64 > limit {
        return Err(Error::SizeLimit(label.to_owned()));
    }
    Ok(buf)
}

#[cfg(feature = "zip")]
fn read_zip_entry_bounded<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    label: &Path,
    name: &str,
    limit: u64,
) -> Result<Vec<u8>, Error> {
    let entry = match archive.by_name(name) {
        Ok(e) => e,
        Err(zip::result::ZipError::FileNotFound) => {
            return Err(Error::MissingFile(name.to_owned()));
        }
        Err(source) => {
            return Err(Error::Zip {
                path: PathBuf::from(label),
                source,
            });
        }
    };
    if entry.size() > limit {
        return Err(Error::SizeLimit(name.to_owned()));
    }
    let mut buf = Vec::new();
    let read = entry
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|source| Error::Io {
            path: PathBuf::from(label),
            source,
        })?;
    if read as u64 > limit {
        return Err(Error::SizeLimit(name.to_owned()));
    }
    Ok(buf)
}

#[cfg(feature = "zip")]
fn verify_optional_sha256(file: &str, bytes: &[u8], expected: Option<&str>) -> Result<(), Error> {
    if let Some(expected) = expected {
        let actual = crate::sha256_hex(bytes);
        if actual != expected {
            return Err(Error::ChecksumMismatch {
                file: file.to_owned(),
                expected: expected.to_owned(),
                actual,
            });
        }
    }
    Ok(())
}
