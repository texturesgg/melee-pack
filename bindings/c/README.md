# melee-pack C99 ABI

Drop-in C99 / C++17 bindings (`melee_pack.h`) for loading, patching (RFC 8878 Zstd raw-prefix), and cosmetically verifying **MEP-1 (Melee Asset Packs & Cosmetic Safety)** packs from C/C++ Melee ports, emulators, and tools.

## Build from source

```sh
cargo build --release --locked -p melee-pack-c
```

Produces `target/release/libmelee_pack.{a,so,dylib}` (or `melee_pack.{lib,dll}` on Windows) alongside `include/melee_pack.h`.
