# AGENTS.md

Standalone MIT-licensed Rust crate (`texturesgg/melee-pack`) implementing
**MEP-1 (Melee Asset Packs & Cosmetic Safety)**: `pack.json` manifest
validation, `.zip`/directory pack I/O, RFC 8878 Zstandard raw-prefix dictionary
patches, fail-closed cosmetic-safety verification via `tgg-hsd`, and first-party
C99/C++17 ABI bindings (`c-api` feature + `bindings/c`).

## Policy

- License: MIT (`Saavylab LLC`). Keep the crate standalone and client-agnostic
  with zero disc-image (`gc-iso`), client, or catalog dependencies.
- Clean-room & BYOD: never commit copyrighted game bytes or Nintendo assets
  (conformance tests use synthetic clean-room vectors only).
- Changes land via branch + PR (agents may merge once CI is green) or direct
  commits to `main` after local checks pass.
- `v*` release tags and registry publishing are owner-only.

## Layout & conventions

- `#![cfg_attr(not(feature = "c-api"), forbid(unsafe_code))]` with
  `#[forbid(unsafe_code)]` on all pure-Rust modules (`manifest`, `pack`,
  `patch`, `verify`), plus `#![warn(missing_docs)]` (CI enforces
  `RUSTDOCFLAGS=-D warnings`).
- Feature flags: `default = ["zip", "patch"]`, `c-api = ["zip", "patch"]`.
  Keep `--no-default-features` pure Rust and `wasm32-unknown-unknown`-compatible
  (no `zip` or `zstd`).
- `rustfmt.toml` sets `max_width = 120`.
- All verification and materialization APIs accept a caller-supplied vanilla
  reader callback (`FnMut(&str) -> Result<Option<Vec<u8>>, E>`) or an offline
  `.mep1` `FingerprintBundle` so any host (PC port, emulator, CLI, browser,
  catalog) can integrate cleanly.

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo clippy --locked --no-default-features --all-targets -- -D warnings
cargo clippy --locked --no-default-features --target wasm32-unknown-unknown -- -D warnings
cargo test --locked
cargo test --locked --all-features
cargo test --locked --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features
cargo package --locked
cargo build --release --locked -p melee-pack-c
```
