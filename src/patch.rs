#[cfg(feature = "patch")]
use std::io::{Cursor, Read, Write};

use crate::{Error, MAX_ENTRY_BYTES};

/// Maximum Zstd `windowLog` permitted by MEP-1 Section 3.2 (`2^24` = 16 MiB).
pub const MAX_PATCH_WINDOW_LOG: u32 = 24;
/// Maximum Zstd window size in bytes permitted by MEP-1 Section 3.2 (16 MiB).
pub const MAX_PATCH_WINDOW_BYTES: u64 = 1 << MAX_PATCH_WINDOW_LOG;

const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
#[cfg(feature = "patch")]
const DEFAULT_PATCH_LEVEL: i32 = 9;

/// Validates RFC 8878 single-frame header invariants for MEP-1 Section 3.2:
/// standard magic (`28 B5 2F FD`), `Dictionary_ID_Flag == 0`, `window <= 16 MiB`,
/// and `Frame_Content_Size <= 64 MiB`.
///
/// Returns the declared `Frame_Content_Size` if present in the frame header.
pub fn validate_zstd_patch_header(patch: &[u8]) -> Result<Option<u64>, Error> {
    if patch.len() < 5 || patch[..4] != ZSTD_FRAME_MAGIC {
        return Err(Error::Patch(
            "payload is not a standard RFC 8878 Zstandard frame".into(),
        ));
    }
    let fhd = patch[4];
    let dict_id_flag = fhd & 0b11;
    if dict_id_flag != 0 {
        return Err(Error::Patch(
            "formatted Zstd dictionary IDs are forbidden (raw prefix dictionary required)".into(),
        ));
    }
    if (fhd & 0b1000) != 0 {
        return Err(Error::Patch("Zstd frame header reserved bit is set".into()));
    }
    let single_segment = (fhd & (1 << 5)) != 0;
    let fcs_flag = (fhd >> 6) & 0b11;

    let mut pos = 5usize;
    if !single_segment {
        let wd = *patch
            .get(pos)
            .ok_or_else(|| Error::Patch("truncated Zstd window descriptor".into()))?;
        pos += 1;
        let exponent = u32::from(wd >> 3);
        let mantissa = u64::from(wd & 0b111);
        let shift = 10u32 + exponent;
        let window_size = if shift >= 64 {
            u64::MAX
        } else {
            let base = 1u64 << shift;
            base.saturating_add((base >> 3).saturating_mul(mantissa))
        };
        if window_size > MAX_PATCH_WINDOW_BYTES {
            return Err(Error::Patch(format!(
                "Zstd window size {window_size} exceeds MEP-1 limit of {MAX_PATCH_WINDOW_BYTES} bytes"
            )));
        }
    }

    let fcs = match (fcs_flag, single_segment) {
        (0, false) => None,
        (0, true) => {
            let b = *patch
                .get(pos)
                .ok_or_else(|| Error::Patch("truncated Zstd content size".into()))?;
            Some(u64::from(b))
        }
        (1, _) => {
            let bytes: [u8; 2] = patch
                .get(pos..pos + 2)
                .ok_or_else(|| Error::Patch("truncated Zstd content size".into()))?
                .try_into()
                .expect("2-byte slice");
            Some(u64::from(u16::from_le_bytes(bytes)) + 256)
        }
        (2, _) => {
            let bytes: [u8; 4] = patch
                .get(pos..pos + 4)
                .ok_or_else(|| Error::Patch("truncated Zstd content size".into()))?
                .try_into()
                .expect("4-byte slice");
            Some(u64::from(u32::from_le_bytes(bytes)))
        }
        (3, _) => {
            let bytes: [u8; 8] = patch
                .get(pos..pos + 8)
                .ok_or_else(|| Error::Patch("truncated Zstd content size".into()))?
                .try_into()
                .expect("8-byte slice");
            Some(u64::from_le_bytes(bytes))
        }
        _ => unreachable!(),
    };

    if let Some(size) = fcs {
        if size > MAX_ENTRY_BYTES {
            return Err(Error::SizeLimit(format!("patched output ({size} bytes)")));
        }
        if single_segment && size > MAX_PATCH_WINDOW_BYTES {
            return Err(Error::Patch(format!(
                "single-segment Zstd frame size {size} exceeds MEP-1 window limit of {MAX_PATCH_WINDOW_BYTES} bytes"
            )));
        }
    }

    Ok(fcs)
}

/// Creates a clean-room MEP-1 Section 3.2 Zstd patch (single RFC 8878 frame)
/// encoding `target` using `base` as a raw-content prefix dictionary.
///
/// The output is wire-compatible with `zstd --patch-from=<base> <target>`.
#[cfg(feature = "patch")]
pub fn create_zstd_patch(base: &[u8], target: &[u8]) -> Result<Vec<u8>, Error> {
    if target.len() as u64 > MAX_ENTRY_BYTES {
        return Err(Error::SizeLimit("patch target".into()));
    }
    let mut encoder = zstd::stream::write::Encoder::with_dictionary(Vec::new(), DEFAULT_PATCH_LEVEL, base)
        .map_err(|e| Error::Patch(format!("failed to initialize zstd encoder: {e}")))?;
    encoder
        .include_checksum(true)
        .map_err(|e| Error::Patch(format!("failed to enable zstd checksum: {e}")))?;
    encoder
        .set_pledged_src_size(Some(target.len() as u64))
        .map_err(|e| Error::Patch(format!("failed to set zstd content size: {e}")))?;

    let span = base.len().max(target.len());
    if span > 0 {
        let wlog = span
            .saturating_add(1)
            .next_power_of_two()
            .trailing_zeros()
            .clamp(10, MAX_PATCH_WINDOW_LOG);
        encoder
            .window_log(wlog)
            .map_err(|e| Error::Patch(format!("failed to set zstd windowLog: {e}")))?;
        if base.len() >= 128 * 1024 {
            encoder
                .long_distance_matching(true)
                .map_err(|e| Error::Patch(format!("failed to enable zstd long-distance matching: {e}")))?;
        }
    }

    encoder
        .write_all(target)
        .map_err(|e| Error::Patch(format!("failed to encode zstd patch: {e}")))?;
    encoder
        .finish()
        .map_err(|e| Error::Patch(format!("failed to finish zstd patch: {e}")))
}

/// Applies a MEP-1 Section 3.2 Zstd raw-prefix patch to `base` after verifying
/// `SHA256(base) == expected_base_sha256` and enforcing single-frame, window
/// (`<= 16 MiB`), output size (`<= 64 MiB`), and zero-trailing-bytes rules.
#[cfg(feature = "patch")]
pub fn apply_zstd_patch(base: &[u8], expected_base_sha256: &str, patch: &[u8]) -> Result<Vec<u8>, Error> {
    crate::manifest::validate_sha256_hex(expected_base_sha256, "base_sha256")?;
    let actual_base = crate::sha256_hex(base);
    if actual_base != expected_base_sha256 {
        return Err(Error::ChecksumMismatch {
            file: "base".into(),
            expected: expected_base_sha256.to_owned(),
            actual: actual_base,
        });
    }

    let fcs = validate_zstd_patch_header(patch)?;

    let mut decoder = zstd::stream::read::Decoder::with_dictionary(Cursor::new(patch), base)
        .map_err(|e| Error::Patch(format!("failed to initialize zstd decoder: {e}")))?
        .single_frame();
    decoder
        .window_log_max(MAX_PATCH_WINDOW_LOG)
        .map_err(|e| Error::Patch(format!("failed to set zstd windowLogMax: {e}")))?;

    let mut out = match fcs {
        Some(len) => Vec::with_capacity((len as usize).min(1024 * 1024)),
        None => Vec::new(),
    };
    let mut limited = (&mut decoder).take(MAX_ENTRY_BYTES.saturating_add(1));
    limited
        .read_to_end(&mut out)
        .map_err(|e| Error::Patch(format!("failed to decode zstd patch: {e}")))?;
    if out.len() as u64 > MAX_ENTRY_BYTES {
        return Err(Error::SizeLimit("patched output".into()));
    }
    if let Some(expected_len) = fcs
        && out.len() as u64 != expected_len
    {
        return Err(Error::Patch(format!(
            "zstd frame content size mismatch: header declared {expected_len}, decoded {}",
            out.len()
        )));
    }

    let consumed = decoder.finish().position();
    if consumed != patch.len() as u64 {
        return Err(Error::Patch(format!(
            "zstd patch has {} trailing byte(s) after the first frame",
            patch.len() as u64 - consumed
        )));
    }

    Ok(out)
}
