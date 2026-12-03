//! C99 / C++17 FFI implementation for `melee-pack` (MEP-1).
//!
//! Enabled via the opt-in `c-api` feature. Pure C/C++ hosts link the prebuilt
//! `melee-pack-c` (`bindings/c`) static/shared library; Rust-bundling hosts
//! (like a single-staticlib C/Rust game port) can enable `features = ["c-api"]`
//! and invoke [`crate::export_c_api!`] in their staticlib crate so all
//! `melee_pack_*` symbols are exported with zero boilerplate.
//!
//! All boolean flags use explicit `u8` (`0` = false, non-zero = true) rather
//! than C `bool` so hosts compiled with `-Dbool=int` (such as Melee decomp
//! ports) never hit ABI layout mismatches across C99/C17/C23/MSVC.

use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr;
use std::slice;

use sha2::{Digest, Sha256};

use crate::{EntryMode, SafetyVerdict};

/// Canonical C99/C++17 header (`include/melee_pack.h`) bundled in the crate
/// tarball so C/C++ and Rust-bundling hosts can emit or include it directly
/// without duplicating ABI declarations.
pub const C_HEADER: &str = include_str!("../include/melee_pack.h");

/// Entry application mode: whole-file replacement (`MELEE_PACK_MODE_REPLACE`).
pub const MELEE_PACK_MODE_REPLACE: u8 = 0;
/// Entry application mode: RFC 8878 Zstd raw-prefix patch (`MELEE_PACK_MODE_PATCH`).
pub const MELEE_PACK_MODE_PATCH: u8 = 1;

/// Vanilla reader return code: fatal disc/I/O error (`MELEE_PACK_READ_ERR`).
pub const MELEE_PACK_READ_ERR: i32 = -1;
/// Vanilla reader return code: file not found on clean disc (`MELEE_PACK_READ_NOT_FOUND`).
pub const MELEE_PACK_READ_NOT_FOUND: i32 = 0;
/// Vanilla reader return code: file loaded into `*out_data` / `*out_len` (`MELEE_PACK_READ_OK`).
pub const MELEE_PACK_READ_OK: i32 = 1;

/// Caller-supplied vanilla NTSC 1.02 disc reader callback.
///
/// `disc_path` is a NUL-terminated UTF-8 path with a leading `/` (e.g. `"/PlFxNr.dat"`).
/// Return `> 0` ([`MELEE_PACK_READ_OK`]) after writing `*out_data` and `*out_len`,
/// `0` ([`MELEE_PACK_READ_NOT_FOUND`]) if the file is absent from the clean disc,
/// or `< 0` ([`MELEE_PACK_READ_ERR`]) on a fatal disc/I/O error.
pub type MeleePackReadVanillaFn = unsafe extern "C" fn(
    user: *mut c_void,
    disc_path: *const c_char,
    out_data: *mut *mut u8,
    out_len: *mut usize,
) -> i32;

/// Optional buffer deallocator paired with [`MeleePackReadVanillaFn`].
pub type MeleePackFreeBufFn = unsafe extern "C" fn(user: *mut c_void, data: *mut u8, len: usize);

/// C-compatible view of one materialized and verified entry inside [`MeleePack`].
///
/// All pointers remain valid until [`free`] (`melee_pack_free`) is called.
#[repr(C)]
pub struct MeleePackEntry {
    /// Target disc path with leading `/` (e.g. `"/PlFxNr.dat"`).
    pub disc_path: *const c_char,
    /// Relative POSIX file path inside the pack (e.g. `"files/PlFxNr.dat"`).
    pub file: *const c_char,
    /// Entry application mode ([`MELEE_PACK_MODE_REPLACE`] or [`MELEE_PACK_MODE_PATCH`]).
    pub mode: u8,
    /// Non-zero when proven cosmetic and the pack does not declare `gameplay-override`.
    pub is_cosmetic: u8,
    /// Raw 32-byte SHA-256 digest of the materialized `data` bytes.
    pub sha256: [u8; 32],
    /// Pointer to the materialized output bytes.
    pub data: *const u8,
    /// Byte length of `data`.
    pub data_len: usize,
    /// UTF-8 non-cosmetic reason (empty string when `is_cosmetic != 0`).
    pub reason: *const c_char,
}

struct OwnedEntry {
    disc_path: CString,
    file: CString,
    mode: u8,
    is_cosmetic: u8,
    sha256: [u8; 32],
    data: Vec<u8>,
    reason: CString,
}

/// Opaque C handle to a loaded, materialized, and cosmetically verified MEP-1 pack.
pub struct MeleePack {
    id: CString,
    name: CString,
    version: CString,
    is_cosmetic: u8,
    needs_gameplay_override: u8,
    entries: Vec<OwnedEntry>,
}

unsafe fn opt_cstr(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(ptr) }.to_str().ok()?;
    if s.is_empty() { None } else { Some(s.to_owned()) }
}

unsafe fn copy_cstr_utf8(dst: *mut c_char, cap: usize, msg: &str) {
    if dst.is_null() || cap == 0 {
        return;
    }
    let max_bytes = cap - 1;
    let mut len = msg.len().min(max_bytes);
    while len > 0 && !msg.is_char_boundary(len) {
        len -= 1;
    }
    if let Some(nul) = msg.as_bytes()[..len].iter().position(|&b| b == 0) {
        len = nul;
    }
    unsafe {
        if len > 0 {
            ptr::copy_nonoverlapping(msg.as_ptr(), dst.cast::<u8>(), len);
        }
        *dst.add(len) = 0;
    }
}

fn cstring_lossy(s: &str) -> CString {
    if s.as_bytes().contains(&0) {
        CString::new(s.replace('\0', "")).unwrap_or_default()
    } else {
        CString::new(s).unwrap_or_default()
    }
}

fn format_verdict_reason(verdict: &SafetyVerdict, needs_gameplay_override: bool) -> String {
    match verdict {
        SafetyVerdict::Cosmetic => {
            if needs_gameplay_override {
                "pack declares gameplay-override".to_owned()
            } else {
                String::new()
            }
        }
        SafetyVerdict::Gameplay { reason, path } => match path {
            Some(p) if !p.is_empty() => format!("{reason} ({p})"),
            _ => reason.clone(),
        },
        SafetyVerdict::NotApplicable => "not verifiable as cosmetic".to_owned(),
    }
}

fn load_pack_impl(
    path: &Path,
    read_vanilla: Option<MeleePackReadVanillaFn>,
    free_buf: Option<MeleePackFreeBufFn>,
    user: *mut c_void,
) -> Result<MeleePack, String> {
    let loaded = crate::load_pack(path).map_err(|e| e.to_string())?;

    // Cache vanilla disc reads by lowercase disc slot so `materialize_pack_with`
    // and `verify_pack_with` never query the caller's disc reader twice for the same slot.
    let mut vanilla_cache: HashMap<String, Option<Vec<u8>>> = HashMap::new();
    let mut read_slot = |disc_slot: &str| -> Result<Option<Vec<u8>>, String> {
        let key = disc_slot.to_ascii_lowercase();
        if let Some(cached) = vanilla_cache.get(&key) {
            return Ok(cached.clone());
        }
        let Some(read_cb) = read_vanilla else {
            vanilla_cache.insert(key, None);
            return Ok(None);
        };
        let disc_path = format!("/{}", disc_slot.trim_start_matches('/'));
        let c_path = CString::new(disc_path).map_err(|_| "NUL byte in disc path".to_owned())?;
        let mut out_data: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        let rc = unsafe { read_cb(user, c_path.as_ptr(), &mut out_data, &mut out_len) };
        let result = if rc < 0 {
            if !out_data.is_null()
                && let Some(free_cb) = free_buf
            {
                unsafe { free_cb(user, out_data, out_len) };
            }
            return Err(format!("vanilla reader returned error code {rc}"));
        } else if rc == 0 {
            if !out_data.is_null()
                && let Some(free_cb) = free_buf
            {
                unsafe { free_cb(user, out_data, out_len) };
            }
            None
        } else if out_len == 0 {
            if !out_data.is_null()
                && let Some(free_cb) = free_buf
            {
                unsafe { free_cb(user, out_data, 0) };
            }
            Some(Vec::new())
        } else if out_data.is_null() {
            return Err("vanilla reader returned OK with NULL data and non-zero length".to_owned());
        } else {
            let bytes = unsafe { slice::from_raw_parts(out_data, out_len) }.to_vec();
            if let Some(free_cb) = free_buf {
                unsafe { free_cb(user, out_data, out_len) };
            }
            Some(bytes)
        };
        vanilla_cache.insert(key, result.clone());
        Ok(result)
    };

    let materialized = crate::materialize_pack_with(&loaded, &mut read_slot).map_err(|e| e.to_string())?;
    let verification = crate::verify_pack_with(&loaded, &mut read_slot).map_err(|e| e.to_string())?;

    if materialized.len() != verification.entries.len() {
        return Err("internal MEP-1 entry count mismatch".to_owned());
    }

    let needs_gameplay_override = verification.needs_gameplay_override;
    let pack_is_cosmetic = verification.is_cosmetic();

    let mut entries = Vec::with_capacity(materialized.len());
    for ((disc_path, data), ver) in materialized.into_iter().zip(verification.entries) {
        let digest = Sha256::digest(&data);
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&digest);
        let entry_cosmetic = !needs_gameplay_override && ver.verdict.is_cosmetic();
        let reason = format_verdict_reason(&ver.verdict, needs_gameplay_override);
        let mode = match ver.mode {
            EntryMode::Replace => MELEE_PACK_MODE_REPLACE,
            EntryMode::Patch => MELEE_PACK_MODE_PATCH,
        };
        entries.push(OwnedEntry {
            disc_path: cstring_lossy(&disc_path),
            file: cstring_lossy(&ver.file),
            mode,
            is_cosmetic: u8::from(entry_cosmetic),
            sha256,
            data,
            reason: cstring_lossy(&reason),
        });
    }

    Ok(MeleePack {
        id: cstring_lossy(&loaded.manifest.id),
        name: cstring_lossy(&loaded.manifest.name),
        version: cstring_lossy(&loaded.manifest.version.to_string()),
        is_cosmetic: u8::from(pack_is_cosmetic),
        needs_gameplay_override: u8::from(needs_gameplay_override),
        entries,
    })
}

/// Returns non-zero when `path` exists and looks like a MEP-1 asset pack
/// (an unpacked directory containing `pack.json`, or a `.zip` file).
///
/// # Safety
/// `path` must be NULL or point to a valid NUL-terminated UTF-8 string.
pub unsafe extern "C" fn is_pack(path: *const c_char) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(path_str) = (unsafe { opt_cstr(path) }) else {
            return 0;
        };
        let p = Path::new(&path_str);
        u8::from(p.exists() && crate::is_pack_path(p))
    }))
    .unwrap_or(0)
}

/// Loads, validates, materializes (`replace` + RFC 8878 Zstd `patch`), and
/// cosmetically verifies a MEP-1 asset pack from `path` (directory or `.zip`).
///
/// Returns an owned [`MeleePack`] pointer on success (free with [`free`]), or
/// NULL on error with a human-readable message written into `err`.
///
/// # Safety
/// - `path` must be NULL or a valid NUL-terminated UTF-8 string.
/// - `read_vanilla` / `free_buf`, if present, must uphold the [`MeleePackReadVanillaFn`]
///   and [`MeleePackFreeBufFn`] contracts with `user`.
/// - `err`, if non-NULL, must point to at least `err_cap` writable bytes.
pub unsafe extern "C" fn load(
    path: *const c_char,
    read_vanilla: Option<MeleePackReadVanillaFn>,
    free_buf: Option<MeleePackFreeBufFn>,
    user: *mut c_void,
    err: *mut c_char,
    err_cap: usize,
) -> *mut MeleePack {
    if !err.is_null() && err_cap > 0 {
        unsafe { *err = 0 };
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let Some(path_str) = (unsafe { opt_cstr(path) }) else {
            return Err("null or invalid UTF-8 pack path".to_owned());
        };
        load_pack_impl(Path::new(&path_str), read_vanilla, free_buf, user)
    }));
    match res {
        Ok(Ok(pack)) => Box::into_raw(Box::new(pack)),
        Ok(Err(msg)) => {
            unsafe { copy_cstr_utf8(err, err_cap, &msg) };
            ptr::null_mut()
        }
        Err(_) => {
            unsafe { copy_cstr_utf8(err, err_cap, "MEP-1 pack loader panicked") };
            ptr::null_mut()
        }
    }
}

/// Returns the pack's manifest `id`, or `""` if `pack` is NULL.
///
/// # Safety
/// `pack` must be NULL or a valid pointer returned by [`load`].
pub unsafe extern "C" fn id(pack: *const MeleePack) -> *const c_char {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { pack.as_ref() }.map_or(c"".as_ptr(), |p| p.id.as_ptr())
    }))
    .unwrap_or(c"".as_ptr())
}

/// Returns the pack's manifest `name`, or `""` if `pack` is NULL.
///
/// # Safety
/// `pack` must be NULL or a valid pointer returned by [`load`].
pub unsafe extern "C" fn name(pack: *const MeleePack) -> *const c_char {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { pack.as_ref() }.map_or(c"".as_ptr(), |p| p.name.as_ptr())
    }))
    .unwrap_or(c"".as_ptr())
}

/// Returns the pack's manifest `version` string, or `""` if `pack` is NULL.
///
/// # Safety
/// `pack` must be NULL or a valid pointer returned by [`load`].
pub unsafe extern "C" fn version(pack: *const MeleePack) -> *const c_char {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { pack.as_ref() }.map_or(c"".as_ptr(), |p| p.version.as_ptr())
    }))
    .unwrap_or(c"".as_ptr())
}

/// Returns non-zero only when every entry is proven cosmetic and the pack does
/// not declare `gameplay-override` in `need`.
///
/// # Safety
/// `pack` must be NULL or a valid pointer returned by [`load`].
pub unsafe extern "C" fn is_cosmetic(pack: *const MeleePack) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { pack.as_ref() }.map_or(0, |p| p.is_cosmetic)
    }))
    .unwrap_or(0)
}

/// Returns non-zero when the pack declares `gameplay-override` in `need`.
///
/// # Safety
/// `pack` must be NULL or a valid pointer returned by [`load`].
pub unsafe extern "C" fn needs_gameplay_override(pack: *const MeleePack) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { pack.as_ref() }.map_or(0, |p| p.needs_gameplay_override)
    }))
    .unwrap_or(0)
}

/// Returns the number of materialized entries in `pack` (0 if `pack` is NULL).
///
/// # Safety
/// `pack` must be NULL or a valid pointer returned by [`load`].
pub unsafe extern "C" fn entry_count(pack: *const MeleePack) -> usize {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { pack.as_ref() }.map_or(0, |p| p.entries.len())
    }))
    .unwrap_or(0)
}

/// Populates `*out` with entry `index` (in manifest order).
/// Returns non-zero on success, or `0` on NULL arguments or out-of-bounds index.
///
/// # Safety
/// `pack` must be NULL or a valid pointer returned by [`load`]; `out` must be
/// NULL or point to writable memory for [`MeleePackEntry`].
pub unsafe extern "C" fn entry(pack: *const MeleePack, index: usize, out: *mut MeleePackEntry) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(pack) = (unsafe { pack.as_ref() }) else {
            return 0;
        };
        if out.is_null() {
            return 0;
        }
        let Some(item) = pack.entries.get(index) else {
            return 0;
        };
        unsafe {
            *out = MeleePackEntry {
                disc_path: item.disc_path.as_ptr(),
                file: item.file.as_ptr(),
                mode: item.mode,
                is_cosmetic: item.is_cosmetic,
                sha256: item.sha256,
                data: item.data.as_ptr(),
                data_len: item.data.len(),
                reason: item.reason.as_ptr(),
            };
        }
        1
    }))
    .unwrap_or(0)
}

/// Frees a [`MeleePack`] returned by [`load`] (safe to pass NULL).
///
/// # Safety
/// `pack` must be NULL or a pointer previously returned by [`load`] that has
/// not already been freed.
pub unsafe extern "C" fn free(pack: *mut MeleePack) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !pack.is_null() {
            drop(unsafe { Box::from_raw(pack) });
        }
    }));
}

/// Defines and exports all 10 `#[unsafe(no_mangle)]` `melee_pack_*` C99 ABI
/// symbols in the invoking crate.
///
/// Invoke this once in a `staticlib`/`cdylib` crate (such as `melee-pack-c` or
/// a single-staticlib C/Rust game host) so every symbol is exported cleanly on
/// Linux, macOS, and Windows DLL/LIB targets without duplicating FFI code.
#[macro_export]
macro_rules! export_c_api {
    () => {
        /// Returns non-zero when `path` exists and looks like a MEP-1 asset pack.
        ///
        /// # Safety
        /// See [`melee_pack::ffi::is_pack`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_pack_is_pack(path: *const ::std::ffi::c_char) -> u8 {
            unsafe { $crate::ffi::is_pack(path) }
        }

        /// Loads, validates, materializes, and cosmetically verifies a MEP-1 pack.
        ///
        /// # Safety
        /// See [`melee_pack::ffi::load`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_pack_load(
            path: *const ::std::ffi::c_char,
            read_vanilla: ::core::option::Option<$crate::ffi::MeleePackReadVanillaFn>,
            free_buf: ::core::option::Option<$crate::ffi::MeleePackFreeBufFn>,
            user: *mut ::std::ffi::c_void,
            err: *mut ::std::ffi::c_char,
            err_cap: usize,
        ) -> *mut $crate::ffi::MeleePack {
            unsafe { $crate::ffi::load(path, read_vanilla, free_buf, user, err, err_cap) }
        }

        /// Returns the pack's manifest `id`.
        ///
        /// # Safety
        /// See [`melee_pack::ffi::id`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_pack_id(pack: *const $crate::ffi::MeleePack) -> *const ::std::ffi::c_char {
            unsafe { $crate::ffi::id(pack) }
        }

        /// Returns the pack's manifest `name`.
        ///
        /// # Safety
        /// See [`melee_pack::ffi::name`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_pack_name(pack: *const $crate::ffi::MeleePack) -> *const ::std::ffi::c_char {
            unsafe { $crate::ffi::name(pack) }
        }

        /// Returns the pack's manifest `version` string.
        ///
        /// # Safety
        /// See [`melee_pack::ffi::version`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_pack_version(pack: *const $crate::ffi::MeleePack) -> *const ::std::ffi::c_char {
            unsafe { $crate::ffi::version(pack) }
        }

        /// Returns non-zero only when every entry is proven cosmetic and the
        /// pack does not declare `gameplay-override`.
        ///
        /// # Safety
        /// See [`melee_pack::ffi::is_cosmetic`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_pack_is_cosmetic(pack: *const $crate::ffi::MeleePack) -> u8 {
            unsafe { $crate::ffi::is_cosmetic(pack) }
        }

        /// Returns non-zero when the pack declares `gameplay-override` in `need`.
        ///
        /// # Safety
        /// See [`melee_pack::ffi::needs_gameplay_override`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_pack_needs_gameplay_override(pack: *const $crate::ffi::MeleePack) -> u8 {
            unsafe { $crate::ffi::needs_gameplay_override(pack) }
        }

        /// Returns the number of materialized entries in `pack`.
        ///
        /// # Safety
        /// See [`melee_pack::ffi::entry_count`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_pack_entry_count(pack: *const $crate::ffi::MeleePack) -> usize {
            unsafe { $crate::ffi::entry_count(pack) }
        }

        /// Populates `*out` with entry `index`.
        ///
        /// # Safety
        /// See [`melee_pack::ffi::entry`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_pack_entry(
            pack: *const $crate::ffi::MeleePack,
            index: usize,
            out: *mut $crate::ffi::MeleePackEntry,
        ) -> u8 {
            unsafe { $crate::ffi::entry(pack, index, out) }
        }

        /// Frees a [`melee_pack::ffi::MeleePack`].
        ///
        /// # Safety
        /// See [`melee_pack::ffi::free`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_pack_free(pack: *mut $crate::ffi::MeleePack) {
            unsafe { $crate::ffi::free(pack) }
        }
    };
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;

    use super::*;
    use crate::{AssetPackManifest, SCHEMA, create_zstd_patch, sha256_hex, write_pack_zip};

    fn decode_hex(s: &str) -> Vec<u8> {
        let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        clean
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| {
                let hi = (c[0] as char).to_digit(16).unwrap();
                let lo = (c[1] as char).to_digit(16).unwrap();
                ((hi << 4) | lo) as u8
            })
            .collect()
    }

    /// Clean-room MEP-1 Section 7.1 Vector A (246-byte synthetic costume DAT).
    fn vector_a_costume() -> Vec<u8> {
        decode_hex(
            "000000f6000000a0000000020000000200000000000000000000000000000000\
             0000000000000000000000400000000000000000000000000000000000000000\
             3f8000003f8000003f8000000000000000000000000000000000000000000000\
             0000000000000010000000000000000000000080000000000000000000000000\
             3f8000003f8000003f8000000000000040000000000000000000000000000000\
             1111111111111111111111111111111122222222222222222222222222222222\
             00000008000000500000000000000000000000900000000b546573745f6a6f69\
             6e7400546573745f6d6174616e696d5f6a6f696e7400",
        )
    }

    struct FakeDisc {
        files: HashMap<String, Vec<u8>>,
        reads: usize,
        allocs: usize,
        frees: usize,
        fail_with_error: bool,
    }

    unsafe extern "C" fn fake_read_vanilla(
        user: *mut c_void,
        disc_path: *const c_char,
        out_data: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32 {
        let disc = unsafe { &mut *user.cast::<FakeDisc>() };
        disc.reads += 1;
        if disc.fail_with_error {
            return MELEE_PACK_READ_ERR;
        }
        let path = unsafe { CStr::from_ptr(disc_path) }
            .to_string_lossy()
            .to_ascii_lowercase();
        let Some(bytes) = disc.files.get(&path) else {
            return MELEE_PACK_READ_NOT_FOUND;
        };
        let boxed = bytes.clone().into_boxed_slice();
        let len = boxed.len();
        let raw = Box::into_raw(boxed).cast::<u8>();
        disc.allocs += 1;
        unsafe {
            *out_data = raw;
            *out_len = len;
        }
        MELEE_PACK_READ_OK
    }

    unsafe extern "C" fn fake_free_buf(user: *mut c_void, data: *mut u8, len: usize) {
        if data.is_null() {
            return;
        }
        let disc = unsafe { &mut *user.cast::<FakeDisc>() };
        disc.frees += 1;
        let slice_ptr = ptr::slice_from_raw_parts_mut(data, len);
        drop(unsafe { Box::from_raw(slice_ptr) });
    }

    #[test]
    fn zip_pack_loads_replace_and_zstd_patch_and_verifies_cosmetic() {
        let dir = tempfile::tempdir().unwrap();
        let vanilla = vector_a_costume();
        let mut cosmetic_replace = vanilla.clone();
        cosmetic_replace[0xA0..0xB0].fill(0x99);

        let mut cosmetic_patched = vanilla.clone();
        cosmetic_patched[0xA0..0xB0].fill(0x77);
        let patch_bytes = create_zstd_patch(&vanilla, &cosmetic_patched).unwrap();

        let manifest_json = format!(
            r#"{{
              "schema": "{SCHEMA}",
              "id": "saavy.crimson-fox",
              "version": "1.2.0",
              "name": "Crimson Fox",
              "authors": ["Saavy"],
              "entries": [
                {{
                  "disc_path": "/PlFxNr.dat",
                  "mode": "replace",
                  "file": "files/PlFxNr.dat",
                  "sha256": "{}"
                }},
                {{
                  "disc_path": "/PlFxOr.dat",
                  "mode": "patch",
                  "file": "files/PlFxOr.dat.zst",
                  "sha256": "{}",
                  "base_sha256": "{}"
                }}
              ]
            }}"#,
            sha256_hex(&cosmetic_replace),
            sha256_hex(&patch_bytes),
            sha256_hex(&vanilla),
        );
        let manifest = AssetPackManifest::from_json_slice(manifest_json.as_bytes()).unwrap();

        let files = BTreeMap::from([
            ("files/PlFxNr.dat".to_owned(), cosmetic_replace.clone()),
            ("files/PlFxOr.dat.zst".to_owned(), patch_bytes),
        ]);
        let zip_path = dir.path().join("crimson-fox.zip");
        write_pack_zip(&manifest, &files, &BTreeMap::new(), &zip_path).unwrap();

        let c_zip = CString::new(zip_path.to_str().unwrap()).unwrap();
        assert_ne!(unsafe { is_pack(c_zip.as_ptr()) }, 0);

        let mut disc = FakeDisc {
            files: HashMap::from([
                ("/plfxnr.dat".to_owned(), vanilla.clone()),
                ("/plfxor.dat".to_owned(), vanilla),
            ]),
            reads: 0,
            allocs: 0,
            frees: 0,
            fail_with_error: false,
        };

        let mut err = [0 as c_char; 256];
        let pack = unsafe {
            load(
                c_zip.as_ptr(),
                Some(fake_read_vanilla),
                Some(fake_free_buf),
                (&mut disc as *mut FakeDisc).cast::<c_void>(),
                err.as_mut_ptr(),
                err.len(),
            )
        };
        assert!(
            !pack.is_null(),
            "unexpected error: {}",
            unsafe { CStr::from_ptr(err.as_ptr()) }.to_string_lossy()
        );
        // Vanilla caching: each disc slot is read at most once across materialize + verify.
        assert_eq!(disc.reads, 2);
        assert_eq!(disc.allocs, 2);
        assert_eq!(disc.frees, 2);

        unsafe {
            assert_eq!(CStr::from_ptr(id(pack)).to_str().unwrap(), "saavy.crimson-fox");
            assert_eq!(CStr::from_ptr(name(pack)).to_str().unwrap(), "Crimson Fox");
            assert_eq!(CStr::from_ptr(version(pack)).to_str().unwrap(), "1.2.0");
            assert_ne!(is_cosmetic(pack), 0);
            assert_eq!(needs_gameplay_override(pack), 0);
            assert_eq!(entry_count(pack), 2);

            let mut e0 = std::mem::zeroed::<MeleePackEntry>();
            assert_ne!(entry(pack, 0, &mut e0), 0);
            assert_eq!(CStr::from_ptr(e0.disc_path).to_str().unwrap(), "/PlFxNr.dat");
            assert_eq!(CStr::from_ptr(e0.file).to_str().unwrap(), "files/PlFxNr.dat");
            assert_eq!(e0.mode, MELEE_PACK_MODE_REPLACE);
            assert_ne!(e0.is_cosmetic, 0);
            assert_eq!(CStr::from_ptr(e0.reason).to_str().unwrap(), "");
            assert_eq!(slice::from_raw_parts(e0.data, e0.data_len), cosmetic_replace.as_slice());

            let mut e1 = std::mem::zeroed::<MeleePackEntry>();
            assert_ne!(entry(pack, 1, &mut e1), 0);
            assert_eq!(CStr::from_ptr(e1.disc_path).to_str().unwrap(), "/PlFxOr.dat");
            assert_eq!(CStr::from_ptr(e1.file).to_str().unwrap(), "files/PlFxOr.dat.zst");
            assert_eq!(e1.mode, MELEE_PACK_MODE_PATCH);
            assert_ne!(e1.is_cosmetic, 0);
            assert_eq!(CStr::from_ptr(e1.reason).to_str().unwrap(), "");
            assert_eq!(slice::from_raw_parts(e1.data, e1.data_len), cosmetic_patched.as_slice());

            let expected_sha = Sha256::digest(&cosmetic_patched);
            assert_eq!(e1.sha256, expected_sha.as_slice());

            let mut oob = std::mem::zeroed::<MeleePackEntry>();
            assert_eq!(entry(pack, 2, &mut oob), 0);
            free(pack);
        }
    }

    #[test]
    fn dir_pack_classifies_gameplay_changes_and_gameplay_override_need() {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("bone-shift");
        fs::create_dir_all(pack_dir.join("files")).unwrap();

        let vanilla = vector_a_costume();
        let mut gameplay_mod = vanilla.clone();
        // Mutate child joint Y translation (gameplay-affecting bone rest transform).
        gameplay_mod[0x90..0x94].copy_from_slice(&2.5f32.to_be_bytes());
        fs::write(pack_dir.join("files/PlFxNr.dat"), &gameplay_mod).unwrap();

        let manifest_json = format!(
            r#"{{
              "schema": "{SCHEMA}",
              "id": "saavy.bone-shift",
              "version": "0.1.0",
              "name": "Bone Shift",
              "authors": ["Saavy"],
              "entries": [{{
                "disc_path": "/PlFxNr.dat",
                "mode": "replace",
                "file": "files/PlFxNr.dat",
                "sha256": "{}"
              }}]
            }}"#,
            sha256_hex(&gameplay_mod),
        );
        let manifest = AssetPackManifest::from_json_slice(manifest_json.as_bytes()).unwrap();
        fs::write(
            pack_dir.join("pack.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let c_dir = CString::new(pack_dir.to_str().unwrap()).unwrap();
        assert_ne!(unsafe { is_pack(c_dir.as_ptr()) }, 0);

        let mut disc = FakeDisc {
            files: HashMap::from([("/plfxnr.dat".to_owned(), vanilla.clone())]),
            reads: 0,
            allocs: 0,
            frees: 0,
            fail_with_error: false,
        };
        let mut err = [0 as c_char; 256];
        let pack = unsafe {
            load(
                c_dir.as_ptr(),
                Some(fake_read_vanilla),
                Some(fake_free_buf),
                (&mut disc as *mut FakeDisc).cast::<c_void>(),
                err.as_mut_ptr(),
                err.len(),
            )
        };
        assert!(!pack.is_null());
        unsafe {
            assert_eq!(is_cosmetic(pack), 0);
            assert_eq!(needs_gameplay_override(pack), 0);
            let mut e0 = std::mem::zeroed::<MeleePackEntry>();
            assert_ne!(entry(pack, 0, &mut e0), 0);
            assert_eq!(e0.is_cosmetic, 0);
            let reason = CStr::from_ptr(e0.reason).to_str().unwrap();
            assert!(!reason.is_empty(), "gameplay verdict must include reason");
            free(pack);
        }

        // Now verify `need: ["gameplay-override"]` forces !cosmetic even on a cosmetic edit.
        let mut cosmetic_only = vanilla;
        cosmetic_only[0xA0..0xB0].fill(0x88);
        fs::write(pack_dir.join("files/PlFxNr.dat"), &cosmetic_only).unwrap();
        let mut override_manifest = manifest;
        override_manifest.need.push("gameplay-override".into());
        override_manifest.entries[0].sha256 = Some(sha256_hex(&cosmetic_only));
        fs::write(
            pack_dir.join("pack.json"),
            serde_json::to_vec_pretty(&override_manifest).unwrap(),
        )
        .unwrap();

        let pack2 = unsafe {
            load(
                c_dir.as_ptr(),
                Some(fake_read_vanilla),
                Some(fake_free_buf),
                (&mut disc as *mut FakeDisc).cast::<c_void>(),
                err.as_mut_ptr(),
                err.len(),
            )
        };
        assert!(!pack2.is_null());
        unsafe {
            assert_ne!(needs_gameplay_override(pack2), 0);
            assert_eq!(is_cosmetic(pack2), 0);
            let mut e0 = std::mem::zeroed::<MeleePackEntry>();
            assert_ne!(entry(pack2, 0, &mut e0), 0);
            assert_eq!(e0.is_cosmetic, 0);
            assert!(
                CStr::from_ptr(e0.reason)
                    .to_str()
                    .unwrap()
                    .contains("gameplay-override")
            );
            free(pack2);
        }
        assert_eq!(disc.allocs, disc.frees);
    }

    #[test]
    fn fail_closed_on_bad_hash_zip_slip_unknown_need_missing_vanilla_and_null_guards() {
        let dir = tempfile::tempdir().unwrap();
        let vanilla = vector_a_costume();
        let mut disc = FakeDisc {
            files: HashMap::from([("/plfxnr.dat".to_owned(), vanilla.clone())]),
            reads: 0,
            allocs: 0,
            frees: 0,
            fail_with_error: false,
        };
        let mut err = [0 as c_char; 256];

        // 1. Bad entry SHA-256
        let bad_hash_dir = dir.path().join("bad-hash");
        fs::create_dir_all(bad_hash_dir.join("files")).unwrap();
        fs::write(bad_hash_dir.join("files/PlFxNr.dat"), &vanilla).unwrap();
        let bad_hash_manifest = format!(
            r#"{{
              "schema": "{SCHEMA}",
              "id": "saavy.bad-hash",
              "version": "1.0.0",
              "name": "Bad Hash",
              "authors": ["Saavy"],
              "entries": [{{
                "disc_path": "/PlFxNr.dat",
                "mode": "replace",
                "file": "files/PlFxNr.dat",
                "sha256": "{}"
              }}]
            }}"#,
            "0".repeat(64)
        );
        fs::write(bad_hash_dir.join("pack.json"), bad_hash_manifest).unwrap();
        let c_bad_hash = CString::new(bad_hash_dir.to_str().unwrap()).unwrap();
        let p = unsafe {
            load(
                c_bad_hash.as_ptr(),
                Some(fake_read_vanilla),
                Some(fake_free_buf),
                (&mut disc as *mut FakeDisc).cast::<c_void>(),
                err.as_mut_ptr(),
                err.len(),
            )
        };
        assert!(p.is_null());
        assert!(
            unsafe { CStr::from_ptr(err.as_ptr()) }
                .to_string_lossy()
                .contains("SHA-256 mismatch")
        );

        // 2. Zip-slip / path traversal in `file`
        let slip_dir = dir.path().join("zip-slip");
        fs::create_dir_all(&slip_dir).unwrap();
        let slip_manifest = format!(
            r#"{{
              "schema": "{SCHEMA}",
              "id": "saavy.slip",
              "version": "1.0.0",
              "name": "Slip",
              "authors": ["Saavy"],
              "entries": [{{
                "disc_path": "/PlFxNr.dat",
                "mode": "replace",
                "file": "../escape.dat"
              }}]
            }}"#
        );
        fs::write(slip_dir.join("pack.json"), slip_manifest).unwrap();
        let c_slip = CString::new(slip_dir.to_str().unwrap()).unwrap();
        let p = unsafe {
            load(
                c_slip.as_ptr(),
                Some(fake_read_vanilla),
                Some(fake_free_buf),
                (&mut disc as *mut FakeDisc).cast::<c_void>(),
                err.as_mut_ptr(),
                err.len(),
            )
        };
        assert!(p.is_null());
        assert!(
            unsafe { CStr::from_ptr(err.as_ptr()) }
                .to_string_lossy()
                .contains("unsafe path")
        );

        // 3. Unsupported `need` key
        let need_dir = dir.path().join("unknown-need");
        fs::create_dir_all(need_dir.join("files")).unwrap();
        fs::write(need_dir.join("files/PlFxNr.dat"), &vanilla).unwrap();
        let need_manifest = format!(
            r#"{{
              "schema": "{SCHEMA}",
              "id": "saavy.future",
              "version": "1.0.0",
              "name": "Future",
              "authors": ["Saavy"],
              "need": ["quantum-shaders"],
              "entries": [{{
                "disc_path": "/PlFxNr.dat",
                "mode": "replace",
                "file": "files/PlFxNr.dat"
              }}]
            }}"#
        );
        fs::write(need_dir.join("pack.json"), need_manifest).unwrap();
        let c_need = CString::new(need_dir.to_str().unwrap()).unwrap();
        let p = unsafe {
            load(
                c_need.as_ptr(),
                Some(fake_read_vanilla),
                Some(fake_free_buf),
                (&mut disc as *mut FakeDisc).cast::<c_void>(),
                err.as_mut_ptr(),
                err.len(),
            )
        };
        assert!(p.is_null());
        assert!(
            unsafe { CStr::from_ptr(err.as_ptr()) }
                .to_string_lossy()
                .contains("quantum-shaders")
        );

        // 4. Patch entry with wrong `base_sha256` fails closed
        let mut patched = vanilla.clone();
        patched[0xA0..0xB0].fill(0x55);
        let patch_bytes = create_zstd_patch(&vanilla, &patched).unwrap();
        let bad_base_dir = dir.path().join("bad-base");
        fs::create_dir_all(bad_base_dir.join("files")).unwrap();
        fs::write(bad_base_dir.join("files/PlFxNr.dat.zst"), &patch_bytes).unwrap();
        let bad_base_manifest = format!(
            r#"{{
              "schema": "{SCHEMA}",
              "id": "saavy.bad-base",
              "version": "1.0.0",
              "name": "Bad Base",
              "authors": ["Saavy"],
              "entries": [{{
                "disc_path": "/PlFxNr.dat",
                "mode": "patch",
                "file": "files/PlFxNr.dat.zst",
                "base_sha256": "{}"
              }}]
            }}"#,
            "f".repeat(64)
        );
        fs::write(bad_base_dir.join("pack.json"), bad_base_manifest).unwrap();
        let c_bad_base = CString::new(bad_base_dir.to_str().unwrap()).unwrap();
        let p = unsafe {
            load(
                c_bad_base.as_ptr(),
                Some(fake_read_vanilla),
                Some(fake_free_buf),
                (&mut disc as *mut FakeDisc).cast::<c_void>(),
                err.as_mut_ptr(),
                err.len(),
            )
        };
        assert!(p.is_null());
        assert!(
            unsafe { CStr::from_ptr(err.as_ptr()) }
                .to_string_lossy()
                .contains("SHA-256 mismatch")
        );

        // 5. Patch entry referencing a disc file missing from vanilla fails closed
        let missing_vanilla_dir = dir.path().join("missing-vanilla");
        fs::create_dir_all(missing_vanilla_dir.join("files")).unwrap();
        fs::write(missing_vanilla_dir.join("files/PlMissing.dat.zst"), &patch_bytes).unwrap();
        let missing_vanilla_manifest = format!(
            r#"{{
              "schema": "{SCHEMA}",
              "id": "saavy.missing-vanilla",
              "version": "1.0.0",
              "name": "Missing Vanilla",
              "authors": ["Saavy"],
              "entries": [{{
                "disc_path": "/PlMissing.dat",
                "mode": "patch",
                "file": "files/PlMissing.dat.zst",
                "base_sha256": "{}"
              }}]
            }}"#,
            sha256_hex(&vanilla)
        );
        fs::write(missing_vanilla_dir.join("pack.json"), missing_vanilla_manifest).unwrap();
        let c_missing = CString::new(missing_vanilla_dir.to_str().unwrap()).unwrap();
        let p = unsafe {
            load(
                c_missing.as_ptr(),
                Some(fake_read_vanilla),
                Some(fake_free_buf),
                (&mut disc as *mut FakeDisc).cast::<c_void>(),
                err.as_mut_ptr(),
                err.len(),
            )
        };
        assert!(p.is_null());
        assert!(
            unsafe { CStr::from_ptr(err.as_ptr()) }
                .to_string_lossy()
                .contains("PlMissing.dat")
        );

        // 6. Vanilla reader fatal error (< 0) aborts load cleanly
        let ok_dir = dir.path().join("reader-err");
        fs::create_dir_all(ok_dir.join("files")).unwrap();
        fs::write(ok_dir.join("files/PlFxNr.dat"), &vanilla).unwrap();
        let ok_manifest = format!(
            r#"{{
              "schema": "{SCHEMA}",
              "id": "saavy.reader-err",
              "version": "1.0.0",
              "name": "Reader Err",
              "authors": ["Saavy"],
              "entries": [{{
                "disc_path": "/PlFxNr.dat",
                "mode": "replace",
                "file": "files/PlFxNr.dat"
              }}]
            }}"#
        );
        fs::write(ok_dir.join("pack.json"), ok_manifest).unwrap();
        let c_ok = CString::new(ok_dir.to_str().unwrap()).unwrap();
        disc.fail_with_error = true;
        let p = unsafe {
            load(
                c_ok.as_ptr(),
                Some(fake_read_vanilla),
                Some(fake_free_buf),
                (&mut disc as *mut FakeDisc).cast::<c_void>(),
                err.as_mut_ptr(),
                err.len(),
            )
        };
        assert!(p.is_null());
        assert!(
            unsafe { CStr::from_ptr(err.as_ptr()) }
                .to_string_lossy()
                .contains("vanilla reader returned error code")
        );

        // 7. Null vanilla reader on replace entry loads but fails closed as non-cosmetic
        let p = unsafe { load(c_ok.as_ptr(), None, None, ptr::null_mut(), err.as_mut_ptr(), err.len()) };
        assert!(!p.is_null());
        unsafe {
            assert_eq!(is_cosmetic(p), 0);
            free(p);
        }

        // 8. Null guards and non-existent path
        unsafe {
            assert_eq!(is_pack(ptr::null()), 0);
            assert_eq!(is_pack(c"/definitely/does/not/exist.zip".as_ptr()), 0);
            assert!(load(ptr::null(), None, None, ptr::null_mut(), err.as_mut_ptr(), err.len()).is_null());
            assert_eq!(CStr::from_ptr(id(ptr::null())).to_str().unwrap(), "");
            assert_eq!(CStr::from_ptr(name(ptr::null())).to_str().unwrap(), "");
            assert_eq!(CStr::from_ptr(version(ptr::null())).to_str().unwrap(), "");
            assert_eq!(entry_count(ptr::null()), 0);
            assert_eq!(is_cosmetic(ptr::null()), 0);
            assert_eq!(needs_gameplay_override(ptr::null()), 0);
            assert_eq!(entry(ptr::null(), 0, ptr::null_mut()), 0);
            free(ptr::null_mut());
        }
        assert_eq!(disc.allocs, disc.frees);
    }

    #[test]
    fn c_header_contains_matching_version() {
        let ver = env!("CARGO_PKG_VERSION");
        let parts: Vec<&str> = ver.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert!(C_HEADER.contains(&format!("#define MELEE_PACK_VERSION_MAJOR {}", parts[0])));
        assert!(C_HEADER.contains(&format!("#define MELEE_PACK_VERSION_MINOR {}", parts[1])));
        assert!(C_HEADER.contains(&format!("#define MELEE_PACK_VERSION_PATCH {}", parts[2])));
    }
}
