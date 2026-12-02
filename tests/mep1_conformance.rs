//! Clean-room MEP-1 conformance tests (Vectors A and D, manifest validation,
//! Zstd raw-prefix patch bounds, and pack zip roundtrips).

use std::collections::BTreeMap;

use melee_pack::{
    AssetPackManifest, EntryMode, Error, FingerprintBundle, LoadedPack, PackEntry, SCHEMA, SafetyVerdict, sha256_hex,
    validate_zstd_patch_header, verify_pack_against_bundle, verify_pack_with,
};
use tgg_hsd::safety::{GameplayFingerprint, fingerprint_costume};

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

/// MEP-1 Section 7.1 Vector A (246-byte clean-room synthetic costume).
fn vector_a() -> Vec<u8> {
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

#[test]
fn manifest_validation_rejects_bad_inputs() {
    let base = AssetPackManifest {
        schema: SCHEMA.into(),
        id: "author.crimson-fox".into(),
        version: semver::Version::new(1, 0, 0),
        name: "Crimson Fox".into(),
        authors: vec!["Alice".into()],
        need: Vec::new(),
        entries: vec![PackEntry {
            disc_path: "/PlFxNr.dat".into(),
            mode: EntryMode::Replace,
            file: "files/PlFxNr.dat".into(),
            sha256: None,
            base_sha256: None,
        }],
        previews: BTreeMap::new(),
    };
    assert!(base.validate().is_ok());

    let mut bad_need = base.clone();
    bad_need.need.push("future-capability".into());
    assert!(matches!(bad_need.validate(), Err(Error::UnknownNeed(_))));

    let mut bad_path = base.clone();
    bad_path.entries[0].file = "../escape.dat".into();
    assert!(matches!(bad_path.validate(), Err(Error::UnsafePath(_))));

    let mut dup = base.clone();
    dup.entries.push(PackEntry {
        disc_path: "/plfxnr.dat".into(),
        mode: EntryMode::Replace,
        file: "files/other.dat".into(),
        sha256: None,
        base_sha256: None,
    });
    assert!(matches!(dup.validate(), Err(Error::Manifest(_))));

    let mut patch_no_base = base;
    patch_no_base.entries[0].mode = EntryMode::Patch;
    assert!(matches!(patch_no_base.validate(), Err(Error::Manifest(_))));
}

#[test]
fn zstd_header_validator_rejects_unsafe_frames() {
    assert!(matches!(validate_zstd_patch_header(b"nope"), Err(Error::Patch(_))));

    // Vector D header is valid and declares 246 bytes.
    let vector_d = decode_hex("28b52ffd24f66d0000089903000350c0bbebe429130479db89f2");
    assert_eq!(validate_zstd_patch_header(&vector_d).unwrap(), Some(246));

    // Dictionary_ID_Flag != 0 fails closed.
    let mut with_dict_id = vector_d;
    with_dict_id[4] |= 0b01;
    assert!(matches!(
        validate_zstd_patch_header(&with_dict_id),
        Err(Error::Patch(_))
    ));

    // Oversized window descriptor (> 16 MiB, exponent=15 -> 32 MiB) fails closed.
    let huge_window = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 15 << 3, 0x00];
    assert!(matches!(validate_zstd_patch_header(&huge_window), Err(Error::Patch(_))));
}

#[test]
fn offline_and_callback_verification_work_without_optional_features() {
    let vanilla = vector_a();
    let mut cosmetic = vanilla.clone();
    cosmetic[0xA0..0xB0].fill(0x99);
    let mut gameplay = vanilla.clone();
    // Mutate child joint Y translation at 0x20 + 0x40 + 0x30 = 0x90.
    gameplay[0x90..0x94].copy_from_slice(&2.5f32.to_be_bytes());

    let mut bundle = FingerprintBundle::new();
    bundle.insert(
        "PlTest.dat",
        GameplayFingerprint::Costume(fingerprint_costume(&vanilla).unwrap()),
    );

    let manifest = AssetPackManifest {
        schema: SCHEMA.into(),
        id: "author.test".into(),
        version: semver::Version::new(1, 0, 0),
        name: "Test".into(),
        authors: vec!["Alice".into()],
        need: Vec::new(),
        entries: vec![PackEntry {
            disc_path: "/PlTest.dat".into(),
            mode: EntryMode::Replace,
            file: "files/PlTest.dat".into(),
            sha256: Some(sha256_hex(&cosmetic)),
            base_sha256: None,
        }],
        previews: BTreeMap::new(),
    };
    let pack = LoadedPack {
        manifest: manifest.clone(),
        files: BTreeMap::from([("files/PlTest.dat".into(), cosmetic)]),
        previews: BTreeMap::new(),
    };

    assert!(verify_pack_against_bundle(&bundle, &pack).is_cosmetic());
    let cb = verify_pack_with(&pack, |slot| {
        assert_eq!(slot, "PlTest.dat");
        Ok::<_, std::io::Error>(Some(vanilla.clone()))
    })
    .unwrap();
    assert!(cb.is_cosmetic());

    let bad_pack = LoadedPack {
        manifest,
        files: BTreeMap::from([("files/PlTest.dat".into(), gameplay)]),
        previews: BTreeMap::new(),
    };
    let bad = verify_pack_against_bundle(&bundle, &bad_pack);
    assert!(!bad.is_cosmetic());
    assert!(matches!(
        &bad.entries[0].verdict,
        SafetyVerdict::Gameplay { reason, .. } if reason == "joint transforms"
    ));
}

#[cfg(feature = "patch")]
#[test]
fn vector_d_zstd_patch_conformance_and_roundtrip() {
    use melee_pack::{apply_zstd_patch, create_zstd_patch, materialize_pack_with, verify_dat_against_vanilla};

    let base = vector_a();
    let vector_d = decode_hex("28b52ffd24f66d0000089903000350c0bbebe429130479db89f2");
    let base_sha = "b611d374e75e3fcd2bc93f95bae35f007d8357dc86e677d5e8c3f14101826375";
    let patch_sha = "7b402189527c82effe3ce9aa4bdfb05b1e2e74efd04cfdf83be1275622f1f55e";
    let output_sha = "4f003711de659147b28c757933a4d726b472261bf40e29f85a1d123b43fb0531";

    assert_eq!(sha256_hex(&base), base_sha);
    assert_eq!(sha256_hex(&vector_d), patch_sha);

    let decoded = apply_zstd_patch(&base, base_sha, &vector_d).unwrap();
    assert_eq!(decoded.len(), 246);
    assert_eq!(sha256_hex(&decoded), output_sha);
    assert_eq!(verify_dat_against_vanilla(&base, &decoded), SafetyVerdict::Cosmetic);

    // Roundtrip our own encoder on smaller, equal, and larger targets (> 128 KiB LDM path).
    let big_base: Vec<u8> = (0..200_000u32).map(|i| (i.wrapping_mul(31) >> 8) as u8).collect();
    let big_sha = sha256_hex(&big_base);
    let mut smaller = big_base[..120_000].to_vec();
    smaller[40_000..40_064].fill(0xAB);
    let sp = create_zstd_patch(&big_base, &smaller).unwrap();
    assert!(sp.len() < 4096);
    assert_eq!(apply_zstd_patch(&big_base, &big_sha, &sp).unwrap(), smaller);

    let mut larger = big_base.clone();
    larger.extend_from_slice(&[0xCD; 8192]);
    let lp = create_zstd_patch(&big_base, &larger).unwrap();
    assert!(lp.len() < 4096);
    assert_eq!(apply_zstd_patch(&big_base, &big_sha, &lp).unwrap(), larger);

    // Trailing bytes, concatenated frames, and wrong base all fail closed.
    let mut trailing = vector_d.clone();
    trailing.push(0x00);
    assert!(matches!(
        apply_zstd_patch(&base, base_sha, &trailing),
        Err(Error::Patch(_))
    ));

    let mut concat = vector_d.clone();
    concat.extend_from_slice(&vector_d);
    assert!(matches!(
        apply_zstd_patch(&base, base_sha, &concat),
        Err(Error::Patch(_))
    ));

    let mut wrong_base = base.clone();
    wrong_base[0] ^= 0xFF;
    assert!(matches!(
        apply_zstd_patch(&wrong_base, base_sha, &vector_d),
        Err(Error::ChecksumMismatch { .. })
    ));

    // Callback-based verification + materialization on a patch-mode pack.
    let patch_pack = LoadedPack {
        manifest: AssetPackManifest {
            schema: SCHEMA.into(),
            id: "author.patch-test".into(),
            version: semver::Version::new(1, 0, 0),
            name: "Patch Test".into(),
            authors: vec!["Alice".into()],
            need: Vec::new(),
            entries: vec![PackEntry {
                disc_path: "/PlTest.dat".into(),
                mode: EntryMode::Patch,
                file: "files/PlTest.dat.zst".into(),
                sha256: Some(patch_sha.into()),
                base_sha256: Some(base_sha.into()),
            }],
            previews: BTreeMap::new(),
        },
        files: BTreeMap::from([("files/PlTest.dat.zst".into(), vector_d)]),
        previews: BTreeMap::new(),
    };

    let report = verify_pack_with(&patch_pack, |_| Ok::<_, std::io::Error>(Some(base.clone()))).unwrap();
    assert!(report.is_cosmetic());
    let materialized = materialize_pack_with(&patch_pack, |_| Ok::<_, std::io::Error>(Some(base.clone()))).unwrap();
    assert_eq!(materialized[0].0, "/PlTest.dat");
    assert_eq!(materialized[0].1, decoded);

    // Offline bundle fails closed on patch mode.
    let mut bundle = FingerprintBundle::new();
    bundle.insert(
        "PlTest.dat",
        GameplayFingerprint::Costume(fingerprint_costume(&base).unwrap()),
    );
    let offline = verify_pack_against_bundle(&bundle, &patch_pack);
    assert!(!offline.is_cosmetic());
}

#[cfg(all(feature = "zip", feature = "patch"))]
#[test]
fn pack_zip_roundtrip_replace_and_patch() {
    use melee_pack::{create_zstd_patch, load_pack, write_pack_zip};

    let base = vector_a();
    let mut cosmetic = base.clone();
    cosmetic[0xA0..0xB0].fill(0x99);
    let patch = create_zstd_patch(&base, &cosmetic).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("test-pack.zip");
    let manifest = AssetPackManifest {
        schema: SCHEMA.into(),
        id: "author.patch-zip".into(),
        version: semver::Version::new(1, 0, 0),
        name: "Patch Zip".into(),
        authors: vec!["Alice".into()],
        need: Vec::new(),
        entries: vec![PackEntry {
            disc_path: "/PlTest.dat".into(),
            mode: EntryMode::Patch,
            file: "files/PlTest.dat.zst".into(),
            sha256: None,
            base_sha256: Some(sha256_hex(&base)),
        }],
        previews: BTreeMap::from([("csp".into(), "previews/csp.webp".into())]),
    };

    let files = BTreeMap::from([("files/PlTest.dat.zst".into(), patch)]);
    let previews = BTreeMap::from([("previews/csp.webp".into(), b"RIFFdemo".to_vec())]);
    let written = write_pack_zip(&manifest, &files, &previews, &zip_path).unwrap();
    assert!(written.entries[0].sha256.is_some());

    let loaded = load_pack(&zip_path).unwrap();
    let report = verify_pack_with(&loaded, |_| Ok::<_, std::io::Error>(Some(base.clone()))).unwrap();
    assert!(report.is_cosmetic());
}
