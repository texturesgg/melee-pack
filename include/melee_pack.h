/*
 * melee_pack.h - C99 ABI for melee-pack (MEP-1: Melee Asset Packs & Cosmetic Safety)
 *
 * Clean-room, host-agnostic loader, RFC 8878 Zstd raw-prefix patcher, and
 * fail-closed cosmetic-safety verifier for NTSC 1.02 Super Smash Bros. Melee
 * asset packs (.zip archives and unpacked directories containing pack.json).
 *
 * All boolean flags use explicit `uint8_t` (0 = false, non-zero = true) rather
 * than C `bool` so hosts compiled with `-Dbool=int` (such as Melee decomp
 * ports) never hit ABI layout mismatches across C99/C17/C23/MSVC.
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef MELEE_PACK_H
#define MELEE_PACK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MELEE_PACK_VERSION_MAJOR 0
#define MELEE_PACK_VERSION_MINOR 2
#define MELEE_PACK_VERSION_PATCH 0

#ifndef MELEE_PACK_API
#if defined(_WIN32) && !defined(MELEE_PACK_STATIC)
#if defined(MELEE_PACK_EXPORTS)
#define MELEE_PACK_API __declspec(dllexport)
#else
#define MELEE_PACK_API __declspec(dllimport)
#endif
#else
#define MELEE_PACK_API
#endif
#endif

/* Opaque handle to a loaded, materialized, and cosmetically verified MEP-1 pack. */
typedef struct MeleePack MeleePack;

/* Entry application mode (`MeleePackEntry.mode`). */
typedef uint8_t MeleePackEntryMode;
enum {
    MELEE_PACK_MODE_REPLACE = 0,
    MELEE_PACK_MODE_PATCH = 1
};

/* Return codes for `MeleePackReadVanillaFn`. */
enum {
    MELEE_PACK_READ_ERR = -1,       /* Fatal disc/I/O error (aborts pack load) */
    MELEE_PACK_READ_NOT_FOUND = 0,  /* File does not exist on clean NTSC 1.02 disc */
    MELEE_PACK_READ_OK = 1          /* File loaded into `*out_data` / `*out_len` */
};

/* Caller-supplied vanilla NTSC 1.02 disc reader callback.
 *
 * `disc_path` is a NUL-terminated UTF-8 path with a leading '/' (e.g. "/PlFxNr.dat").
 * Return:
 *   > 0 (`MELEE_PACK_READ_OK`)        : file found; write buffer pointer to `*out_data`
 *                                       and byte length to `*out_len`.
 *     0 (`MELEE_PACK_READ_NOT_FOUND`) : file does not exist on the clean disc.
 *   < 0 (`MELEE_PACK_READ_ERR`)       : fatal disc/I/O error; aborts `melee_pack_load`.
 *
 * Each unique `disc_path` (case-insensitive) is queried at most once per `melee_pack_load`.
 */
typedef int32_t (*MeleePackReadVanillaFn)(
    void* user,
    const char* disc_path,
    uint8_t** out_data,
    size_t* out_len);

/* Optional buffer deallocator paired with `MeleePackReadVanillaFn`.
 * Called once for every non-NULL `*out_data` returned by `read_vanilla`. */
typedef void (*MeleePackFreeBufFn)(void* user, uint8_t* data, size_t len);

/* One materialized and cosmetically verified entry inside a loaded `MeleePack`.
 * All pointers remain valid until `melee_pack_free(pack)` is called. */
typedef struct MeleePackEntry {
    const char* disc_path;      /* Target disc path with leading '/' (e.g. "/PlFxNr.dat") */
    const char* file;           /* Relative POSIX file path inside the pack */
    MeleePackEntryMode mode;    /* MELEE_PACK_MODE_REPLACE or MELEE_PACK_MODE_PATCH */
    uint8_t is_cosmetic;        /* Non-zero when proven cosmetic and pack does not need gameplay-override */
    uint8_t sha256[32];         /* Raw 32-byte SHA-256 digest of the materialized `data` bytes */
    const uint8_t* data;        /* Materialized file bytes */
    size_t data_len;            /* Byte length of `data` */
    const char* reason;         /* UTF-8 non-cosmetic reason (empty string when `is_cosmetic != 0`) */
} MeleePackEntry;

/* Returns non-zero when `path` exists and looks like a MEP-1 asset pack:
 * an unpacked directory containing `pack.json`, or a `.zip` file. */
MELEE_PACK_API uint8_t melee_pack_is_pack(const char* path);

/* Loads, validates, materializes (`replace` + RFC 8878 Zstd `patch`), and
 * cosmetically verifies a MEP-1 asset pack from `path` (directory or `.zip`).
 *
 * `read_vanilla` and `free_buf` may be NULL (without a vanilla reader, `patch`
 * entries fail closed and `replace` entries are classified non-cosmetic).
 *
 * Returns an owned `MeleePack*` on success (free with `melee_pack_free`), or
 * NULL on error with a NUL-terminated UTF-8 message written into `err` (when
 * `err != NULL` and `err_cap > 0`). */
MELEE_PACK_API MeleePack* melee_pack_load(
    const char* path,
    MeleePackReadVanillaFn read_vanilla,
    MeleePackFreeBufFn free_buf,
    void* user,
    char* err,
    size_t err_cap);

/* Returns the pack's manifest `id` (or "" if `pack == NULL`).
 * Valid until `melee_pack_free(pack)`. */
MELEE_PACK_API const char* melee_pack_id(const MeleePack* pack);

/* Returns the pack's manifest `name` (or "" if `pack == NULL`).
 * Valid until `melee_pack_free(pack)`. */
MELEE_PACK_API const char* melee_pack_name(const MeleePack* pack);

/* Returns the pack's manifest `version` string (or "" if `pack == NULL`).
 * Valid until `melee_pack_free(pack)`. */
MELEE_PACK_API const char* melee_pack_version(const MeleePack* pack);

/* Returns non-zero only when every entry is proven cosmetic and the pack does
 * not declare `gameplay-override` in `need` (0 if `pack == NULL`). */
MELEE_PACK_API uint8_t melee_pack_is_cosmetic(const MeleePack* pack);

/* Returns non-zero when the pack declares `gameplay-override` in `need`
 * (0 if `pack == NULL`). */
MELEE_PACK_API uint8_t melee_pack_needs_gameplay_override(const MeleePack* pack);

/* Returns the number of materialized entries in `pack` (0 if `pack == NULL`). */
MELEE_PACK_API size_t melee_pack_entry_count(const MeleePack* pack);

/* Populates `*out` with entry `index` (in manifest order).
 * Returns non-zero on success, or 0 if `pack == NULL`, `out == NULL`, or
 * `index >= melee_pack_entry_count(pack)`. */
MELEE_PACK_API uint8_t melee_pack_entry(
    const MeleePack* pack,
    size_t index,
    MeleePackEntry* out);

/* Frees a `MeleePack*` returned by `melee_pack_load` (safe to pass NULL). */
MELEE_PACK_API void melee_pack_free(MeleePack* pack);

#ifdef __cplusplus
}
#endif

#endif /* MELEE_PACK_H */
