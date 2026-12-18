// Deterministic & confined file persistence for strict-encoded data.
//
// SPDX-License-Identifier: Apache-2.0
//
// Designed in 2019-2026 by Dr Maxim Orlovsky <orlovsky@ubideco.org>
// Written in 2024-2026 by Dr Maxim Orlovsky <orlovsky@ubideco.org>
//
// Copyright (C) 2022-2026 Laboratories for Ubiquitous Deterministic Computing (UBIDECO),
//                         Institute for Distributed and Cognitive Systems (InDCS), Switzerland.
// Copyright (C) 2019-2026 Dr Maxim Orlovsky.
// All rights under the above copyrights are reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
// in compliance with the License. You may obtain a copy of the License at
//
//        http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software distributed under the License
// is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
// or implied. See the License for the specific language governing permissions and limitations under
// the License.

use core::sync::atomic::{AtomicU64, Ordering};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use amplify::confined::{self, Confined};
use strict_encoding::{ErrorKind, ReadRaw, WriteRaw};
use strict_files::{
    DecodeError, DeserializeError, IoError, MaxLen, SerializeError, SerializedBytes, StrictDecode,
    StrictDeserialize, StrictEncode, StrictFileLoad, StrictFileSave, StrictMaxLen, StrictSerialize,
    strict_load, strict_save, strict_save_new,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "strict_files_test_{label}_{}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create isolated test dir");
        Self { path }
    }

    fn path(&self) -> &Path { &self.path }

    fn assert_no_temp_files(&self) {
        for entry in fs::read_dir(&self.path).expect("read test dir").flatten() {
            if let Some(name) = entry.file_name().to_str() {
                assert!(
                    !name.contains(".strict-tmp."),
                    "leftover temporary file was not cleaned up: {name}"
                );
            }
        }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.path); }
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
struct Blob(Confined<Vec<u8>, 0, 1024>);

impl StrictEncode for Blob {
    fn strict_encode<W: WriteRaw>(&self, writer: W) -> Result<W, IoError> {
        self.0.strict_encode(writer)
    }
}

impl StrictDecode for Blob {
    fn strict_decode(reader: &mut impl ReadRaw) -> Result<Self, DecodeError> {
        Confined::strict_decode(reader).map(Self)
    }
}

impl StrictSerialize for Blob {
    type MaxLen = MaxLen<2048>;
}
impl StrictDeserialize for Blob {}

#[derive(Clone, PartialEq, Eq, Debug)]
#[derive(StrictEncode, StrictDecode, StrictSerialize, StrictDeserialize)]
#[strict_encoding(max_len = 64)]
struct TightBlob(Confined<Vec<u8>, 0, 1024>);

#[derive(Clone, PartialEq, Eq, Debug)]
#[derive(StrictEncode, StrictDecode, StrictSerialize, StrictDeserialize)]
#[strict_type(max_len = 5)]
struct SmallPacket {
    id: u32,
    tag: u8,
}

#[test]
fn trait_level_bound_roundtrip_and_atomic_overwrite_safety() {
    let dir = TestDir::new("roundtrip");
    let path = dir.path().join("blob.bin");

    let original = Blob(Confined::try_from(vec![0x11u8; 512]).unwrap());
    original.strict_save(&path).unwrap();
    let loaded = Blob::strict_load(&path).unwrap();
    assert_eq!(loaded, original);

    // Compatibility aliases behave identically without turbofish
    let updated = Blob(Confined::try_from(vec![0x22u8; 256]).unwrap());
    updated.strict_serialize_to_file(&path).unwrap();
    assert_eq!(Blob::strict_deserialize_from_file(&path).unwrap(), updated);

    // Trait-level MaxLen (64 < 258 bytes) leaves existing file intact and cleans up temp files
    assert_eq!(<TightBlob as StrictSerialize>::MaxLen::MAX_LEN, 64);
    let tight_oversize = TightBlob(Confined::try_from(vec![0x33u8; 256]).unwrap());
    assert!(matches!(
        tight_oversize.strict_save(&path),
        Err(SerializeError::Confinement(confined::Error::Oversize {
            max_len: 64,
            ..
        }))
    ));
    assert_eq!(Blob::strict_load(&path).unwrap(), updated);
    dir.assert_no_temp_files();

    // Failing standalone atomic serialization (MAX = 64 < 258 bytes) also preserves existing file
    assert!(matches!(
        strict_save::<_, 64>(&updated, &path),
        Err(SerializeError::Confinement(confined::Error::Oversize {
            max_len: 64,
            ..
        }))
    ));
    assert_eq!(Blob::strict_load(&path).unwrap(), updated);
    dir.assert_no_temp_files();

    // Trailing byte triggers DataNotEntirelyConsumed
    {
        let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(&[0x99]).unwrap();
    }
    assert_eq!(
        Blob::strict_load(&path),
        Err(DeserializeError::DataNotEntirelyConsumed)
    );
}

#[test]
fn strict_save_new_enforces_exclusivity_and_confinement_cleanup() {
    let dir = TestDir::new("save_new");
    let path = dir.path().join("exclusive.bin");

    let pkt = SmallPacket {
        id: 0x0102_0304,
        tag: 7,
    };
    pkt.strict_save_new(&path).unwrap();
    assert_eq!(SmallPacket::strict_load(&path).unwrap(), pkt);

    // Attempting strict_save_new over an existing file fails with AlreadyExists and preserves data
    let other = SmallPacket {
        id: 0xDEAD_BEEF,
        tag: 9,
    };
    match other.strict_save_new(&path) {
        Err(SerializeError::Io(err)) => assert_eq!(err.kind(), ErrorKind::AlreadyExists),
        res => panic!("expected AlreadyExists, got {res:?}"),
    }
    assert_eq!(SmallPacket::strict_load(&path).unwrap(), pkt);
    dir.assert_no_temp_files();

    // Failing trait-level and standalone confinement on strict_save_new leaves neither target file
    // nor temp files
    let oversize_path = dir.path().join("never_created.bin");
    let tight = TightBlob(Confined::try_from(vec![0xAAu8; 128]).unwrap());
    assert!(matches!(
        tight.strict_save_new(&oversize_path),
        Err(SerializeError::Confinement(confined::Error::Oversize {
            max_len: 64,
            ..
        }))
    ));
    assert!(!oversize_path.exists());
    dir.assert_no_temp_files();

    let blob = Blob(Confined::try_from(vec![0xAAu8; 128]).unwrap());
    assert!(matches!(
        strict_save_new::<_, 32>(&blob, &oversize_path),
        Err(SerializeError::Confinement(confined::Error::Oversize {
            max_len: 32,
            ..
        }))
    ));
    assert!(!oversize_path.exists());
    dir.assert_no_temp_files();
}

#[test]
fn oversize_truncated_and_missing_files_fail_cleanly() {
    let dir = TestDir::new("errors");

    // Missing file returns NotFound
    let missing = dir.path().join("does_not_exist.bin");
    match SmallPacket::strict_load(&missing) {
        Err(DeserializeError::Decode(DecodeError::Io(err))) => {
            assert_eq!(err.kind(), ErrorKind::NotFound);
        }
        other => panic!("expected NotFound, got {other:?}"),
    }

    // Truncated file returns UnexpectedEof
    let truncated_path = dir.path().join("truncated.bin");
    fs::write(&truncated_path, [0x01u8, 0x02]).unwrap();
    match SmallPacket::strict_load(&truncated_path) {
        Err(DeserializeError::Decode(DecodeError::Io(err))) => {
            assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
        }
        other => panic!("expected UnexpectedEof, got {other:?}"),
    }

    // Payload exceeding trait MaxLen or standalone MAX fails with Confinement(Oversize)
    let big_path = dir.path().join("oversize.bin");
    let big = Blob(Confined::try_from(vec![0x55u8; 300]).unwrap());
    big.strict_save(&big_path).unwrap();
    assert!(matches!(
        TightBlob::strict_load(&big_path),
        Err(DeserializeError::Decode(DecodeError::Confinement(
            confined::Error::Oversize { max_len: 64, .. }
        )))
    ));
    assert!(matches!(
        strict_load::<Blob, 64>(&big_path),
        Err(DeserializeError::Decode(DecodeError::Confinement(
            confined::Error::Oversize { max_len: 64, .. }
        )))
    ));

    // Exact-MAX payload followed by 1 extra byte fails with DataNotEntirelyConsumed
    let exact_plus_one = dir.path().join("exact_plus_one.bin");
    SmallPacket { id: 42, tag: 1 }
        .strict_save(&exact_plus_one)
        .unwrap();
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&exact_plus_one)
            .unwrap();
        f.write_all(&[0xFF]).unwrap();
    }
    assert_eq!(
        SmallPacket::strict_load(&exact_plus_one),
        Err(DeserializeError::DataNotEntirelyConsumed)
    );
}

#[test]
fn invalid_paths_long_filenames_and_separate_save_load_impls() {
    let dir = TestDir::new("paths");
    let pkt = SmallPacket { id: 10, tag: 2 };

    // Empty, dot, and trailing-slash directory paths fail immediately without temp leftovers
    for bad in ["", ".", ".."] {
        match pkt.strict_save(bad) {
            Err(SerializeError::Io(err)) => assert_eq!(err.kind(), ErrorKind::InvalidInput),
            other => panic!("expected InvalidInput for {bad:?}, got {other:?}"),
        }
    }

    let sub_dir = dir.path().join("nested_dir");
    fs::create_dir(&sub_dir).unwrap();
    match pkt.strict_save(&sub_dir) {
        Err(SerializeError::Io(err)) => assert_eq!(err.kind(), ErrorKind::IsADirectory),
        other => panic!("expected IsADirectory, got {other:?}"),
    }

    let trailing_sep = format!("{}/", dir.path().join("as_dir").display());
    match pkt.strict_save(&trailing_sep) {
        Err(SerializeError::Io(err)) => assert_eq!(err.kind(), ErrorKind::InvalidInput),
        other => panic!("expected InvalidInput for trailing separator, got {other:?}"),
    }

    // Near-NAME_MAX (245-char) filename succeeds without ENAMETOOLONG on temp file creation
    let long_name = format!("{}.bin", "a".repeat(241));
    assert_eq!(long_name.len(), 245);
    let long_path = dir.path().join(&long_name);
    pkt.strict_save(&long_path).unwrap();
    assert_eq!(SmallPacket::strict_load(&long_path).unwrap(), pkt);
    dir.assert_no_temp_files();

    // Relative bare filename in current working directory
    let bare_name = PathBuf::from(format!(
        ".strict_files_cwd_test_{}_{}.bin",
        std::process::id(),
        TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    struct FileCleanup(PathBuf);
    impl Drop for FileCleanup {
        fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
    }
    let _cleanup = FileCleanup(bare_name.clone());
    pkt.strict_save_new(&bare_name).unwrap();
    assert_eq!(SmallPacket::strict_load(&bare_name).unwrap(), pkt);

    // Encode-only borrowed view (StrictSerialize) and decode-only owned record (StrictDecode) work
    // independently, as do primitive types via standalone functions
    struct BorrowedView<'a>(&'a [u8; 4]);
    impl StrictEncode for BorrowedView<'_> {
        fn strict_encode<W: WriteRaw>(&self, writer: W) -> Result<W, IoError> {
            self.0.strict_encode(writer)
        }
    }
    impl StrictSerialize for BorrowedView<'_> {
        type MaxLen = MaxLen<4>;
    }

    #[derive(PartialEq, Eq, Debug)]
    struct OwnedBytes([u8; 4]);
    impl StrictDecode for OwnedBytes {
        fn strict_decode(reader: &mut impl ReadRaw) -> Result<Self, DecodeError> {
            <[u8; 4]>::strict_decode(reader).map(Self)
        }
    }

    let split_path = dir.path().join("split.bin");
    BorrowedView(&[1, 2, 3, 4])
        .strict_save(&split_path)
        .unwrap();
    assert_eq!(
        strict_load::<OwnedBytes, 4>(&split_path).unwrap(),
        OwnedBytes([1, 2, 3, 4])
    );

    let raw_pkt: SerializedBytes<SmallPacket> = pkt.to_strict_serialized().unwrap();
    assert_eq!(raw_pkt.len(), 5);
    let prim_path = dir.path().join("prim.bin");
    strict_save::<_, 4>(&[9u8, 8, 7, 6], &prim_path).unwrap();
    assert_eq!(strict_load::<[u8; 4], 4>(&prim_path).unwrap(), [9, 8, 7, 6]);
}

#[cfg(unix)]
#[test]
fn unix_symlink_semantics() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new("symlinks");
    let target = dir.path().join("target.bin");
    let link = dir.path().join("link.bin");

    let v1 = SmallPacket { id: 1, tag: 1 };
    let v2 = SmallPacket { id: 2, tag: 2 };
    v1.strict_save(&target).unwrap();
    symlink(&target, &link).unwrap();

    // Atomic rename replaces symlink at `link` rather than mutating `target`
    v2.strict_save(&link).unwrap();
    assert!(
        !fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(SmallPacket::strict_load(&link).unwrap(), v2);
    assert_eq!(SmallPacket::strict_load(&target).unwrap(), v1);

    // Dangling symlink at `dangling` is rejected by `strict_save_new` with AlreadyExists
    let dangling = dir.path().join("dangling.bin");
    symlink(dir.path().join("nonexistent.bin"), &dangling).unwrap();
    match v1.strict_save_new(&dangling) {
        Err(SerializeError::Io(err)) => assert_eq!(err.kind(), ErrorKind::AlreadyExists),
        other => panic!("expected AlreadyExists on dangling symlink, got {other:?}"),
    }
    assert!(
        fs::symlink_metadata(&dangling)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    dir.assert_no_temp_files();
}
