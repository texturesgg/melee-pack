/* Smoke test for melee_pack.h (C99 with -Dbool=int + C++17).
 *
 * Exercises both `replace` and RFC 8878 Zstd raw-prefix `patch` entries inside
 * a real `.zip` MEP-1 pack using clean-room MEP-1 Section 7.1 Vectors A and D.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "melee_pack.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "smoke check failed at line %d: %s\n", __LINE__, #cond); \
            return 1;                                                             \
        }                                                                         \
    } while (0)

/* Clean-room MEP-1 Section 7.1 Vector A (246-byte synthetic costume DAT).
 * SHA-256: b611d374e75e3fcd2bc93f95bae35f007d8357dc86e677d5e8c3f14101826375 */
static const uint8_t VECTOR_A[246] = {
    0x00, 0x00, 0x00, 0xf6, 0x00, 0x00, 0x00, 0xa0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x3f, 0x80, 0x00, 0x00, 0x3f, 0x80, 0x00, 0x00, 0x3f, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x3f, 0x80, 0x00, 0x00, 0x3f, 0x80, 0x00, 0x00, 0x3f, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
    0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0x0b, 0x54, 0x65, 0x73, 0x74, 0x5f, 0x6a, 0x6f, 0x69,
    0x6e, 0x74, 0x00, 0x54, 0x65, 0x73, 0x74, 0x5f, 0x6d, 0x61, 0x74, 0x61, 0x6e, 0x69, 0x6d, 0x5f,
    0x6a, 0x6f, 0x69, 0x6e, 0x74, 0x00
};

/* Clean-room MEP-1 Section 7.1 Vector D (26-byte RFC 8878 Zstd raw-prefix patch
 * over Vector A producing the cosmetic variant with bytes 0xA0..0xB0 set to 0x99).
 * Patch SHA-256:  7b402189527c82effe3ce9aa4bdfb05b1e2e74efd04cfdf83be1275622f1f55e
 * Output SHA-256: 4f003711de659147b28c757933a4d726b472261bf40e29f85a1d123b43fb0531 */
static const uint8_t VECTOR_D[26] = {
    0x28, 0xb5, 0x2f, 0xfd, 0x24, 0xf6, 0x6d, 0x00, 0x00, 0x08, 0x99, 0x03, 0x00,
    0x03, 0x50, 0xc0, 0xbb, 0xeb, 0xe4, 0x29, 0x13, 0x04, 0x79, 0xdb, 0x89, 0xf2
};

static const uint8_t VECTOR_D_OUTPUT_SHA256[32] = {
    0x4f, 0x00, 0x37, 0x11, 0xde, 0x65, 0x91, 0x47, 0xb2, 0x8c, 0x75, 0x79, 0x33, 0xa4, 0xd7, 0x26,
    0xb4, 0x72, 0x26, 0x1b, 0xf4, 0x0e, 0x29, 0xf8, 0x5a, 0x1d, 0x12, 0x3b, 0x43, 0xfb, 0x05, 0x31
};

typedef struct ZipItem {
    const char* name;
    const uint8_t* data;
    size_t len;
} ZipItem;

static uint32_t crc32_bytes(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    size_t i;
    for (i = 0; i < len; i++) {
        int bit;
        crc ^= (uint32_t) data[i];
        for (bit = 0; bit < 8; bit++) {
            if ((crc & 1u) != 0u) {
                crc = (crc >> 1) ^ 0xEDB88320u;
            } else {
                crc >>= 1;
            }
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

static void write_u16_le(FILE* f, uint16_t v) {
    uint8_t b[2];
    b[0] = (uint8_t) (v & 0xFFu);
    b[1] = (uint8_t) ((v >> 8) & 0xFFu);
    (void) fwrite(b, 1, 2, f);
}

static void write_u32_le(FILE* f, uint32_t v) {
    uint8_t b[4];
    b[0] = (uint8_t) (v & 0xFFu);
    b[1] = (uint8_t) ((v >> 8) & 0xFFu);
    b[2] = (uint8_t) ((v >> 16) & 0xFFu);
    b[3] = (uint8_t) ((v >> 24) & 0xFFu);
    (void) fwrite(b, 1, 4, f);
}

static int write_stored_zip(const char* path, const ZipItem* items, size_t count) {
    FILE* f = fopen(path, "wb");
    uint32_t offsets[8];
    uint32_t crcs[8];
    uint32_t cd_offset;
    uint32_t cd_size;
    size_t i;

    if (f == NULL || count > 8) {
        if (f != NULL) {
            (void) fclose(f);
        }
        return 0;
    }

    for (i = 0; i < count; i++) {
        uint16_t name_len = (uint16_t) strlen(items[i].name);
        uint32_t data_len = (uint32_t) items[i].len;
        offsets[i] = (uint32_t) ftell(f);
        crcs[i] = crc32_bytes(items[i].data, items[i].len);

        write_u32_le(f, 0x04034b50u); /* Local file header signature */
        write_u16_le(f, 20u);         /* Version needed */
        write_u16_le(f, 0u);          /* Flags */
        write_u16_le(f, 0u);          /* Compression method: store */
        write_u16_le(f, 0u);          /* Mod time */
        write_u16_le(f, 0u);          /* Mod date */
        write_u32_le(f, crcs[i]);
        write_u32_le(f, data_len);
        write_u32_le(f, data_len);
        write_u16_le(f, name_len);
        write_u16_le(f, 0u);          /* Extra length */
        (void) fwrite(items[i].name, 1, name_len, f);
        (void) fwrite(items[i].data, 1, items[i].len, f);
    }

    cd_offset = (uint32_t) ftell(f);
    for (i = 0; i < count; i++) {
        uint16_t name_len = (uint16_t) strlen(items[i].name);
        uint32_t data_len = (uint32_t) items[i].len;

        write_u32_le(f, 0x02014b50u); /* Central directory header signature */
        write_u16_le(f, 20u);         /* Version made by */
        write_u16_le(f, 20u);         /* Version needed */
        write_u16_le(f, 0u);          /* Flags */
        write_u16_le(f, 0u);          /* Compression method: store */
        write_u16_le(f, 0u);          /* Mod time */
        write_u16_le(f, 0u);          /* Mod date */
        write_u32_le(f, crcs[i]);
        write_u32_le(f, data_len);
        write_u32_le(f, data_len);
        write_u16_le(f, name_len);
        write_u16_le(f, 0u);          /* Extra length */
        write_u16_le(f, 0u);          /* Comment length */
        write_u16_le(f, 0u);          /* Disk number */
        write_u16_le(f, 0u);          /* Internal attributes */
        write_u32_le(f, 0u);          /* External attributes */
        write_u32_le(f, offsets[i]);
        (void) fwrite(items[i].name, 1, name_len, f);
    }

    cd_size = (uint32_t) ftell(f) - cd_offset;
    write_u32_le(f, 0x06054b50u); /* End of central directory signature */
    write_u16_le(f, 0u);          /* Disk number */
    write_u16_le(f, 0u);          /* Start disk */
    write_u16_le(f, (uint16_t) count);
    write_u16_le(f, (uint16_t) count);
    write_u32_le(f, cd_size);
    write_u32_le(f, cd_offset);
    write_u16_le(f, 0u);          /* Comment length */

    if (ferror(f) != 0) {
        (void) fclose(f);
        return 0;
    }
    return fclose(f) == 0;
}

typedef struct FakeDisc {
    size_t reads;
    size_t allocs;
    size_t frees;
} FakeDisc;

static int32_t fake_read_vanilla(
    void* user,
    const char* disc_path,
    uint8_t** out_data,
    size_t* out_len)
{
    FakeDisc* disc = (FakeDisc*) user;
    uint8_t* copy;
    disc->reads += 1;

    if (strcmp(disc_path, "/PlFxNr.dat") != 0 && strcmp(disc_path, "/PlFxOr.dat") != 0) {
        return MELEE_PACK_READ_NOT_FOUND;
    }

    copy = (uint8_t*) malloc(sizeof VECTOR_A);
    if (copy == NULL) {
        return MELEE_PACK_READ_ERR;
    }
    memcpy(copy, VECTOR_A, sizeof VECTOR_A);
    disc->allocs += 1;
    *out_data = copy;
    *out_len = sizeof VECTOR_A;
    return MELEE_PACK_READ_OK;
}

static void fake_free_buf(void* user, uint8_t* data, size_t len) {
    FakeDisc* disc = (FakeDisc*) user;
    (void) len;
    if (data != NULL) {
        disc->frees += 1;
        free(data);
    }
}

int main(void) {
    const char* tmp = getenv("TMPDIR");
    char zip_path[512];
    uint8_t replace_dat[sizeof VECTOR_A];
    const char* manifest_json =
        "{\n"
        "  \"schema\": \"mep.asset-pack/1\",\n"
        "  \"id\": \"smoke.c-test\",\n"
        "  \"version\": \"1.0.0\",\n"
        "  \"name\": \"C Smoke Pack\",\n"
        "  \"authors\": [\"Smoke\"],\n"
        "  \"entries\": [\n"
        "    {\n"
        "      \"disc_path\": \"/PlFxNr.dat\",\n"
        "      \"mode\": \"replace\",\n"
        "      \"file\": \"files/PlFxNr.dat\"\n"
        "    },\n"
        "    {\n"
        "      \"disc_path\": \"/PlFxOr.dat\",\n"
        "      \"mode\": \"patch\",\n"
        "      \"file\": \"files/PlFxOr.dat.zst\",\n"
        "      \"sha256\": \"7b402189527c82effe3ce9aa4bdfb05b1e2e74efd04cfdf83be1275622f1f55e\",\n"
        "      \"base_sha256\": \"b611d374e75e3fcd2bc93f95bae35f007d8357dc86e677d5e8c3f14101826375\"\n"
        "    }\n"
        "  ]\n"
        "}\n";
    ZipItem items[3];
    FakeDisc disc;
    char err[256];
    MeleePack* pack;
    MeleePackEntry e0;
    MeleePackEntry e1;
    MeleePackEntry oob;

#ifdef _WIN32
    if (tmp == NULL) {
        tmp = getenv("TEMP");
    }
#endif
    if (tmp == NULL) {
        tmp = "/tmp";
    }
    snprintf(zip_path, sizeof zip_path, "%s/melee-pack-c-smoke.zip", tmp);

    memcpy(replace_dat, VECTOR_A, sizeof VECTOR_A);
    memset(replace_dat + 0xA0, 0x88, 16);

    items[0].name = "pack.json";
    items[0].data = (const uint8_t*) manifest_json;
    items[0].len = strlen(manifest_json);

    items[1].name = "files/PlFxNr.dat";
    items[1].data = replace_dat;
    items[1].len = sizeof replace_dat;

    items[2].name = "files/PlFxOr.dat.zst";
    items[2].data = VECTOR_D;
    items[2].len = sizeof VECTOR_D;

    CHECK(write_stored_zip(zip_path, items, 3) != 0);
    CHECK(melee_pack_is_pack(zip_path) != 0);
    CHECK(melee_pack_is_pack(NULL) == 0);

    memset(&disc, 0, sizeof disc);
    memset(err, 0, sizeof err);
    pack = melee_pack_load(zip_path, fake_read_vanilla, fake_free_buf, &disc, err, sizeof err);
    if (pack == NULL) {
        fprintf(stderr, "melee_pack_load failed: %s\n", err);
        (void) remove(zip_path);
        return 1;
    }

    /* Vanilla caching: each disc slot is read at most once across materialize + verify. */
    CHECK(disc.reads == 2);
    CHECK(disc.allocs == 2);
    CHECK(disc.frees == 2);

    CHECK(strcmp(melee_pack_id(pack), "smoke.c-test") == 0);
    CHECK(strcmp(melee_pack_name(pack), "C Smoke Pack") == 0);
    CHECK(strcmp(melee_pack_version(pack), "1.0.0") == 0);
    CHECK(melee_pack_is_cosmetic(pack) != 0);
    CHECK(melee_pack_needs_gameplay_override(pack) == 0);
    CHECK(melee_pack_entry_count(pack) == 2);

    memset(&e0, 0, sizeof e0);
    CHECK(melee_pack_entry(pack, 0, &e0) != 0);
    CHECK(strcmp(e0.disc_path, "/PlFxNr.dat") == 0);
    CHECK(strcmp(e0.file, "files/PlFxNr.dat") == 0);
    CHECK(e0.mode == MELEE_PACK_MODE_REPLACE);
    CHECK(e0.is_cosmetic != 0);
    CHECK(e0.data_len == sizeof replace_dat);
    CHECK(memcmp(e0.data, replace_dat, sizeof replace_dat) == 0);
    CHECK(e0.reason[0] == '\0');

    memset(&e1, 0, sizeof e1);
    CHECK(melee_pack_entry(pack, 1, &e1) != 0);
    CHECK(strcmp(e1.disc_path, "/PlFxOr.dat") == 0);
    CHECK(strcmp(e1.file, "files/PlFxOr.dat.zst") == 0);
    CHECK(e1.mode == MELEE_PACK_MODE_PATCH);
    CHECK(e1.is_cosmetic != 0);
    CHECK(e1.data_len == sizeof VECTOR_A);
    CHECK(e1.data[0xA0] == 0x99);
    CHECK(memcmp(e1.sha256, VECTOR_D_OUTPUT_SHA256, 32) == 0);
    CHECK(e1.reason[0] == '\0');

    memset(&oob, 0, sizeof oob);
    CHECK(melee_pack_entry(pack, 2, &oob) == 0);

    melee_pack_free(pack);
    melee_pack_free(NULL);
    CHECK(melee_pack_entry_count(NULL) == 0);
    CHECK(melee_pack_load(NULL, NULL, NULL, NULL, err, sizeof err) == NULL);
    CHECK(err[0] != '\0');

    (void) remove(zip_path);
    printf("melee_pack C99 smoke OK\n");
    return 0;
}
