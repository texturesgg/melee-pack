# melee-pack

Clean-room Rust reference implementation of **MEP-1 (Melee Asset Packs & Cosmetic Safety)** targeting NTSC 1.02 *Super Smash Bros. Melee* (`GALE01` rev 2).

`melee-pack` is MIT-licensed, zero-`unsafe` by default (`#![forbid(unsafe_code)]` on all Rust core modules), and host-agnostic with zero disc-image or client-specific dependencies — callers provide either a vanilla-file reader callback or an offline `.mep1` [`FingerprintBundle`](https://docs.rs/tgg-hsd).

## Features

- **`pack.json` manifest (`mep.asset-pack/1`)**: strict, fail-closed parsing and validation (safe relative POSIX paths, duplicate `disc_path` rejection, unknown `need` capability rejection, SHA-256 verification).
- **Clean-room `mode: "patch"` (feature `patch`, default on)**: single-frame RFC 8878 Zstandard patches compressed with the verified vanilla file (`base_sha256`) as a raw-content prefix dictionary — wire-compatible with `zstd --patch-from=<vanilla> <modded> -o <patch.zst>`, with hard `windowLog <= 24` (16 MiB), output `<= 64 MiB`, `Dictionary_ID_Flag == 0`, and zero-trailing-bytes enforcement.
- **Directory & `.zip` pack I/O (feature `zip`, default on)**: bounded readers and atomic writers with zip-slip and zip-bomb caps.
- **Fail-closed cosmetic-safety verification**: delegates Tier A (costumes) and Tier B (stages, effects, HUD, menus) proofs to [`tgg-hsd`](https://crates.io/crates/tgg-hsd) against either raw vanilla bytes or an offline zero-copyright `.mep1` bundle.
- **WASM-friendly core**: `--no-default-features` compiles cleanly to `wasm32-unknown-unknown` with zero C dependencies for manifest validation and offline `.mep1` verification.
- **C99 / C++17 ABI (`bindings/c` & `c-api` feature)**: drop-in [`melee_pack.h`](include/melee_pack.h) (using explicit `uint8_t` flags — safe under `-Dbool=int`) + prebuilt static/shared archives (`libmelee_pack.a/.so/.dylib`, `melee_pack.lib/.dll`, CMake & pkg-config), plus `melee_pack::export_c_api!()` and `melee_pack::C_HEADER` for Rust-bundling hosts.

## Install

```sh
cargo add melee-pack
```

For `wasm32-unknown-unknown` (manifest validation + offline `.mep1` verification only):

```sh
cargo add melee-pack --no-default-features
```

For C99 / C++17 hosts, download a prebuilt archive from GitHub Releases or build from source:

```sh
cargo build --release --locked -p melee-pack-c
```

## Quick example

```rust,no_run
use std::path::Path;
use melee_pack::{load_pack, verify_pack_with};

let pack = load_pack(Path::new("crimson-fox.zip"))?;
let report = verify_pack_with(&pack, |disc_slot| {
    // Return Ok(Some(vanilla_bytes)) from your clean NTSC 1.02 disc reader,
    // or Ok(None) if the slot does not exist on disc.
    let _ = disc_slot;
    Ok::<_, std::io::Error>(None)
})?;

if report.is_cosmetic() {
    println!("Cosmetic-safe (MEP-1)");
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

Creating a clean-room Zstd patch directly:

```rust
use melee_pack::{apply_zstd_patch, create_zstd_patch, sha256_hex};

let vanilla = b"vanilla base archive bytes ...";
let modded = b"vanilla base archive bytes (edited)!";
let base_sha256 = sha256_hex(vanilla);

let patch = create_zstd_patch(vanilla, modded)?;
let rebuilt = apply_zstd_patch(vanilla, &base_sha256, &patch)?;
assert_eq!(rebuilt, modded);
# Ok::<(), melee_pack::Error>(())
```

## License

MIT — see [LICENSE](LICENSE).
