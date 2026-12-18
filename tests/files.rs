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
use strict_files::{
    Bytes32, DecodeError, DeserializeError, ErrorKind, FramedLoadError, HeaderNameError,
    HeaderNameField, IoError, MaxLen, ReadRaw, STRICT_FILE_HEADER_LEN, STRICT_FILE_MAGIC,
    STRICT_FILE_NAME_LEN, SerializeError, SerializedBytes, StrictDecode, StrictDeserialize,
    StrictEncode, StrictFileHeader, StrictFileLoad, StrictFileMeta, StrictFileSave, StrictFileSpec,
    StrictFramedLoad, StrictFramedSave, StrictMaxLen, StrictSerialize, WriteRaw,
    strict_deserialize_framed, strict_deserialize_framed_any, strict_framed_len,
    strict_from_framed_slice, strict_from_framed_slice_any, strict_inspect_file,
    strict_inspect_framed, strict_load, strict_load_framed, strict_load_framed_any, strict_save,
    strict_save_framed, strict_save_framed_new, strict_save_framed_to, strict_save_new,
    strict_save_to, strict_serialize_framed_to_slice, strict_to_framed_vec, strict_verify_file,
    strict_verify_framed,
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
    assert_eq!(original.strict_save(&path).unwrap(), 514);
    let loaded = Blob::strict_load(&path).unwrap();
    assert_eq!(loaded, original);

    // Compatibility aliases behave identically without turbofish
    let updated = Blob(Confined::try_from(vec![0x22u8; 256]).unwrap());
    assert_eq!(updated.strict_serialize_to_file(&path).unwrap(), 258);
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
    assert_eq!(pkt.strict_save_new(&path).unwrap(), 5);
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
    assert_eq!(strict_save::<_, 4>(&[9u8, 8, 7, 6], &prim_path).unwrap(), 4);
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

#[test]
fn strict_save_to_and_serialize_to_path_overwrite_modes() {
    let dir = TestDir::new("save_to");
    let path = dir.path().join("mode.bin");

    let v1 = SmallPacket { id: 100, tag: 1 };
    let v2 = SmallPacket { id: 200, tag: 2 };

    // overwrite = false creates a new file exclusively
    assert_eq!(v1.strict_save_to(&path, false).unwrap(), 5);
    assert_eq!(SmallPacket::strict_load(&path).unwrap(), v1);

    // overwrite = false on existing file fails with AlreadyExists and preserves original content
    match v2.strict_serialize_to_path(&path, false) {
        Err(SerializeError::Io(err)) => assert_eq!(err.kind(), ErrorKind::AlreadyExists),
        other => panic!("expected AlreadyExists, got {other:?}"),
    }
    assert_eq!(SmallPacket::strict_load(&path).unwrap(), v1);
    dir.assert_no_temp_files();

    // overwrite = true replaces existing file atomically
    assert_eq!(v2.strict_serialize_to_path(&path, true).unwrap(), 5);
    assert_eq!(SmallPacket::strict_load(&path).unwrap(), v2);

    // Standalone strict_save_to honors both modes and preserves file on confinement failure
    let standalone_path = dir.path().join("standalone_mode.bin");
    assert_eq!(
        strict_save_to::<_, 5>(&v1, &standalone_path, false).unwrap(),
        5
    );
    match strict_save_to::<_, 5>(&v2, &standalone_path, false) {
        Err(SerializeError::Io(err)) => assert_eq!(err.kind(), ErrorKind::AlreadyExists),
        other => panic!("expected AlreadyExists, got {other:?}"),
    }
    assert_eq!(SmallPacket::strict_load(&standalone_path).unwrap(), v1);

    let oversize_blob = Blob(Confined::try_from(vec![0xABu8; 128]).unwrap());
    assert!(matches!(
        strict_save_to::<_, 32>(&oversize_blob, &standalone_path, true),
        Err(SerializeError::Confinement(confined::Error::Oversize {
            max_len: 32,
            ..
        }))
    ));
    assert_eq!(SmallPacket::strict_load(&standalone_path).unwrap(), v1);
    strict_save_to::<_, 5>(&v2, &standalone_path, true).unwrap();
    assert_eq!(SmallPacket::strict_load(&standalone_path).unwrap(), v2);
    dir.assert_no_temp_files();
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[derive(StrictEncode, StrictDecode, StrictSerialize, StrictDeserialize)]
#[strict_type(max_len = 64)]
struct LedgerState {
    epoch: u64,
    active: bool,
    digest: [u8; 4],
}

impl StrictFileMeta for LedgerState {
    const LIB_NAME: &'static str = "Consensus";
    const TYPE_NAME: &'static str = "LedgerState";
    const SEM_ID: Bytes32 = Bytes32::from_array([0x42; 32]);
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[derive(StrictEncode, StrictDecode, StrictSerialize, StrictDeserialize)]
#[strict_type(max_len = 64)]
struct OtherState {
    epoch: u64,
    active: bool,
    digest: [u8; 4],
}

impl StrictFileMeta for OtherState {
    const LIB_NAME: &'static str = "Consensus";
    const TYPE_NAME: &'static str = "OtherState";
    const SEM_ID: Bytes32 = Bytes32::from_array([0x42; 32]);
}

#[test]
fn header_wire_layout_and_name_validation() {
    assert_eq!(STRICT_FILE_HEADER_LEN, 128);
    assert_eq!(STRICT_FILE_NAME_LEN, 26);
    assert_eq!(STRICT_FILE_MAGIC, *b"SE\0\0");

    // Exact 26-byte boundary succeeds; 27 bytes fails
    let max_name = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    assert_eq!(max_name.len(), 26);
    let encoded_max = StrictFileHeader::encode_name(max_name).unwrap();
    assert_eq!(
        StrictFileHeader::decode_name(&encoded_max).unwrap(),
        max_name
    );

    let too_long = "ABCDEFGHIJKLMNOPQRSTUVWXYZa";
    assert_eq!(
        StrictFileHeader::encode_name(too_long),
        Err(HeaderNameError::TooLong { len: 27 })
    );
    assert_eq!(
        StrictFileSpec::try_named(too_long, "Ok"),
        Err((HeaderNameField::LibName, HeaderNameError::TooLong {
            len: 27
        }))
    );
    assert_eq!(
        StrictFileSpec::try_named("Ok", "bad\nname"),
        Err((
            HeaderNameField::TypeName,
            HeaderNameError::InvalidAsciiByte {
                index: 3,
                byte: b'\n'
            }
        ))
    );

    // Embedded NUL followed by non-zero trailing byte is rejected
    let mut dirty = [0u8; 26];
    dirty[0..3].copy_from_slice(b"Foo");
    dirty[10] = b'X';
    assert_eq!(
        StrictFileHeader::decode_name(&dirty),
        Err(HeaderNameError::TrailingNonZero {
            index: 10,
            byte: b'X'
        })
    );

    // 128-byte StrictEncode / StrictDecode layout matches to_bytes / from_bytes exactly
    let spec =
        StrictFileSpec::named("MyLib", "MyType").with_sem_id(Bytes32::from_array([0x77; 32]));
    let payload = [0xDE, 0xAD, 0xBE, 0xEF];
    let hdr = StrictFileHeader::new(&spec, 4096, &payload);
    assert!(hdr.verify_checksum(&payload));
    assert!(!hdr.verify_checksum(&[0xDE, 0xAD, 0xBE, 0x00]));

    let bytes = hdr.to_bytes();
    assert_eq!(&bytes[0..4], b"SE\0\0");
    assert_eq!(&bytes[4..12], &4096u64.to_le_bytes());
    assert_eq!(&bytes[12..17], b"MyLib");
    assert_eq!(&bytes[17..38], &[0u8; 21]);
    assert_eq!(&bytes[38..44], b"MyType");
    assert_eq!(&bytes[44..64], &[0u8; 20]);
    assert_eq!(&bytes[64..96], &[0x77u8; 32]);
    let expected_digest = cypherhash::Sha256::new()
        .chain_update(&bytes[0..96])
        .chain_update(&payload)
        .finalize();
    assert_eq!(hdr.checksum.as_slice(), &expected_digest);
    assert_eq!(&bytes[96..128], &expected_digest);

    let serialized = hdr.to_strict_serialized().unwrap();
    assert_eq!(serialized.as_slice(), &bytes[..]);
    let decoded = StrictFileHeader::from_strict_serialized(serialized).unwrap();
    assert_eq!(decoded, hdr);
    let mut hdr_slice = [0u8; STRICT_FILE_HEADER_LEN];
    assert_eq!(
        hdr.strict_serialize_to_slice(&mut hdr_slice).unwrap(),
        STRICT_FILE_HEADER_LEN
    );
    assert_eq!(hdr_slice, bytes);
    assert_eq!(
        StrictFileHeader::from_strict_serialized_slice(&hdr_slice).unwrap(),
        hdr
    );
    assert_eq!(StrictFileHeader::from_bytes(&bytes), hdr);
}

#[test]
fn framed_roundtrip_exclusivity_and_metadata_verification() {
    let dir = TestDir::new("framed");
    let path = dir.path().join("state.se");

    let state = LedgerState {
        epoch: 99,
        active: true,
        digest: [0xCA, 0xFE, 0xBA, 0xBE],
    };

    let hdr = state.strict_save_framed_new(&path).unwrap();
    assert_eq!(hdr.magic, STRICT_FILE_MAGIC);
    assert_eq!(hdr.max_len, 64);
    assert_eq!(hdr.lib_name_str().unwrap(), "Consensus");
    assert_eq!(hdr.type_name_str().unwrap(), "LedgerState");
    assert_eq!(hdr.sem_id, Bytes32::from_array([0x42; 32]));

    // On-disk size is 128-byte header + 13-byte payload = 141 bytes
    assert_eq!(fs::metadata(&path).unwrap().len(), 128 + 13);

    // Exclusive creation rejects existing target on both save_framed_new and save_framed_to(false)
    let state2 = LedgerState {
        epoch: 100,
        active: false,
        digest: [1, 2, 3, 4],
    };
    match state2.strict_save_framed_new(&path) {
        Err(SerializeError::Io(err)) => assert_eq!(err.kind(), ErrorKind::AlreadyExists),
        other => panic!("expected AlreadyExists, got {other:?}"),
    }
    match state2.strict_save_framed_to(&path, false) {
        Err(SerializeError::Io(err)) => assert_eq!(err.kind(), ErrorKind::AlreadyExists),
        other => panic!("expected AlreadyExists, got {other:?}"),
    }
    assert_eq!(LedgerState::strict_load_framed(&path).unwrap(), state);

    // Header inspection and type-erased full-file verification succeed
    assert_eq!(strict_inspect_file(&path).unwrap(), hdr);
    assert_eq!(strict_verify_file::<64>(&path).unwrap(), hdr);
    assert_eq!(
        strict_load_framed_any::<LedgerState, 128>(&path).unwrap(),
        (hdr, state.clone())
    );

    // Mismatched type_name, lib_name, sem_id, and tighter reader MAX are rejected
    assert!(matches!(
        OtherState::strict_load_framed(&path),
        Err(FramedLoadError::TypeNameMismatch { .. })
    ));
    let wrong_lib = StrictFileSpec::named("WrongLib", "LedgerState")
        .with_sem_id(Bytes32::from_array([0x42; 32]));
    assert!(matches!(
        strict_load_framed::<LedgerState, 64>(&wrong_lib, &path),
        Err(FramedLoadError::LibNameMismatch { .. })
    ));
    let wrong_sem = StrictFileSpec::named("Consensus", "LedgerState")
        .with_sem_id(Bytes32::from_array([0x99; 32]));
    assert!(matches!(
        strict_load_framed::<LedgerState, 64>(&wrong_sem, &path),
        Err(FramedLoadError::SemIdMismatch { .. })
    ));
    assert_eq!(
        strict_verify_file::<32>(&path),
        Err(FramedLoadError::MaxLenExceeded {
            header_max_len: 64,
            max_len: 32,
        })
    );

    // Overwrite mode updates file atomically; failing confinement preserves existing framed file
    let updated_hdr = state2.strict_save_framed_to(&path, true).unwrap();
    assert_ne!(updated_hdr.checksum, hdr.checksum);
    assert_eq!(
        LedgerState::strict_load_framed_with_header(&path).unwrap(),
        (updated_hdr, state2.clone())
    );

    let oversize_blob = Blob(Confined::try_from(vec![0x55u8; 200]).unwrap());
    assert!(matches!(
        strict_save_framed::<_, 64>(&oversize_blob, &StrictFileSpec::untyped(), &path),
        Err(SerializeError::Confinement(confined::Error::Oversize {
            max_len: 64,
            ..
        }))
    ));
    assert_eq!(LedgerState::strict_load_framed(&path).unwrap(), state2);
    dir.assert_no_temp_files();
}

#[test]
fn framed_corruption_magic_confinement_and_standalone_errors() {
    let dir = TestDir::new("framed_errors");

    // Short non-strict file (< 128 bytes) with wrong magic immediately reports BadMagic
    let text_path = dir.path().join("not_strict.txt");
    fs::write(&text_path, b"json{}").unwrap();
    assert_eq!(
        strict_inspect_file(&text_path),
        Err(FramedLoadError::BadMagic {
            expected: STRICT_FILE_MAGIC,
            found: *b"json",
        })
    );

    // Valid magic but truncated header (< 128 bytes) reports UnexpectedEof
    let trunc_hdr_path = dir.path().join("trunc_hdr.se");
    fs::write(&trunc_hdr_path, b"SE\0\0short").unwrap();
    match strict_inspect_file(&trunc_hdr_path) {
        Err(FramedLoadError::Deserialize(DeserializeError::Decode(DecodeError::Io(err)))) => {
            assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
        }
        other => panic!("expected UnexpectedEof, got {other:?}"),
    }

    // Bit-flip in payload integer field is caught by SHA-256 ChecksumMismatch
    let state_path = dir.path().join("corrupt_int.se");
    let state = LedgerState {
        epoch: 7,
        active: true,
        digest: [0x10, 0x20, 0x30, 0x40],
    };
    state.strict_save_framed(&state_path).unwrap();
    {
        let mut raw = fs::read(&state_path).unwrap();
        // Flip lowest bit of `epoch` (first byte of payload at offset 128)
        raw[128] ^= 0x01;
        fs::write(&state_path, &raw).unwrap();
    }
    assert!(matches!(
        LedgerState::strict_load_framed(&state_path),
        Err(FramedLoadError::ChecksumMismatch { .. })
    ));
    assert!(matches!(
        strict_verify_file::<64>(&state_path),
        Err(FramedLoadError::ChecksumMismatch { .. })
    ));

    // Bit-flip in `bool` byte (`0x01` -> `0x05`) mid-payload is surfaced as ChecksumMismatch
    // rather than a misleading InvalidBool decode error
    let bool_corrupt_path = dir.path().join("corrupt_bool.se");
    state.strict_save_framed(&bool_corrupt_path).unwrap();
    {
        let mut raw = fs::read(&bool_corrupt_path).unwrap();
        // `active: bool` is at payload offset 8 -> file offset 136
        assert_eq!(raw[136], 1);
        raw[136] = 5;
        fs::write(&bool_corrupt_path, &raw).unwrap();
    }
    assert!(matches!(
        LedgerState::strict_load_framed(&bool_corrupt_path),
        Err(FramedLoadError::ChecksumMismatch { .. })
    ));

    // Bit-flip in header metadata (`lib_name`) is also caught by SHA-256 ChecksumMismatch on
    // type-erased verify / load_framed_any
    let hdr_corrupt_path = dir.path().join("corrupt_hdr.se");
    state.strict_save_framed(&hdr_corrupt_path).unwrap();
    {
        let mut raw = fs::read(&hdr_corrupt_path).unwrap();
        raw[12] = b'X';
        fs::write(&hdr_corrupt_path, &raw).unwrap();
    }
    assert!(matches!(
        strict_verify_file::<64>(&hdr_corrupt_path),
        Err(FramedLoadError::ChecksumMismatch { .. })
    ));
    assert!(matches!(
        strict_load_framed_any::<LedgerState, 64>(&hdr_corrupt_path),
        Err(FramedLoadError::ChecksumMismatch { .. })
    ));

    // Corrupt non-ASCII byte in header name slot fails with InvalidHeaderName
    {
        let mut raw = fs::read(&hdr_corrupt_path).unwrap();
        raw[12] = 0xFF;
        fs::write(&hdr_corrupt_path, &raw).unwrap();
    }
    assert_eq!(
        strict_inspect_file(&hdr_corrupt_path),
        Err(FramedLoadError::InvalidHeaderName {
            field: HeaderNameField::LibName,
            error: HeaderNameError::InvalidAsciiByte {
                index: 0,
                byte: 0xFF,
            },
        })
    );

    // Truncated payload after valid 128-byte header fails with ChecksumMismatch
    let trunc_payload_path = dir.path().join("trunc_payload.se");
    state.strict_save_framed(&trunc_payload_path).unwrap();
    {
        let raw = fs::read(&trunc_payload_path).unwrap();
        fs::write(&trunc_payload_path, &raw[..132]).unwrap();
    }
    assert!(matches!(
        LedgerState::strict_load_framed(&trunc_payload_path),
        Err(FramedLoadError::ChecksumMismatch { .. })
    ));

    // Validly checksummed framed file whose payload has trailing bytes for a smaller type reports
    // DataNotEntirelyConsumed, while tighter header.max_len enforces Oversize even when reader MAX
    // is larger
    let standalone_path = dir.path().join("standalone.se");
    let custom_spec = StrictFileSpec::named("Raw", "Bytes8").with_magic(*b"SF01");
    let saved_hdr =
        strict_save_framed_new::<_, 8>(&[1u8; 8], &custom_spec, &standalone_path).unwrap();
    match strict_save_framed_to::<_, 8>(&[2u8; 8], &custom_spec, &standalone_path, false) {
        Err(SerializeError::Io(err)) => assert_eq!(err.kind(), ErrorKind::AlreadyExists),
        other => panic!("expected AlreadyExists, got {other:?}"),
    }
    assert_eq!(
        strict_load_framed::<[u8; 8], 16>(&custom_spec, &standalone_path).unwrap(),
        (saved_hdr, [1u8; 8])
    );
    assert_eq!(
        strict_load_framed::<[u8; 4], 16>(&custom_spec, &standalone_path),
        Err(FramedLoadError::Deserialize(
            DeserializeError::DataNotEntirelyConsumed
        ))
    );

    // Appending bytes past header.max_len (8) triggers Oversize { max_len: 8 } even when reader
    // MAX is 1024
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&standalone_path)
            .unwrap();
        f.write_all(&[0xAA; 16]).unwrap();
    }
    assert!(matches!(
        strict_load_framed::<Blob, 1024>(&custom_spec, &standalone_path),
        Err(FramedLoadError::Deserialize(DeserializeError::Decode(
            DecodeError::Confinement(confined::Error::Oversize { max_len: 8, .. })
        )))
    ));
    dir.assert_no_temp_files();
}

#[test]
fn framed_slice_vec_and_stream_roundtrip_and_error_parity() {
    let dir = TestDir::new("framed_memory");
    let path = dir.path().join("ledger.se");

    let state = LedgerState {
        epoch: 2026,
        active: true,
        digest: [0x12, 0x34, 0x56, 0x78],
    };

    assert_eq!(state.strict_framed_len().unwrap(), 128 + 13);
    assert_eq!(strict_framed_len::<_, 64>(&state).unwrap(), 141);

    let disk_hdr = state.strict_save_framed(&path).unwrap();
    let disk_bytes = fs::read(&path).unwrap();

    // Zero-allocation slice framing matches on-disk bytes byte-for-byte
    let mut stack_buf = [0u8; 256];
    let (slice_hdr, written) = state
        .strict_serialize_framed_to_slice(&mut stack_buf)
        .unwrap();
    assert_eq!(written, 141);
    assert_eq!(slice_hdr, disk_hdr);
    assert_eq!(&stack_buf[..written], disk_bytes.as_slice());

    // Pre-sized Vec framing matches on-disk bytes
    let (vec_hdr, framed_vec) = state.to_strict_framed_vec().unwrap();
    assert_eq!(vec_hdr, disk_hdr);
    assert_eq!(framed_vec, disk_bytes);

    let spec = LedgerState::strict_file_spec();
    let (standalone_hdr, standalone_vec) = strict_to_framed_vec::<_, 64>(&state, &spec).unwrap();
    assert_eq!(standalone_hdr, disk_hdr);
    assert_eq!(standalone_vec, disk_bytes);
    let mut exact_buf = [0u8; 141];
    assert_eq!(
        strict_serialize_framed_to_slice::<_, 64>(&state, &spec, &mut exact_buf).unwrap(),
        (disk_hdr, 141)
    );
    assert_eq!(&exact_buf[..], disk_bytes.as_slice());

    // Undersized buffers (< 128 and >= 128) report WriteZero, while MaxLen violations take
    // precedence as SerializeError::Confinement regardless of caller buffer length
    let mut too_short_hdr = [0u8; 64];
    match state.strict_serialize_framed_to_slice(&mut too_short_hdr) {
        Err(SerializeError::Io(err)) => assert_eq!(err.kind(), ErrorKind::WriteZero),
        other => panic!("expected WriteZero, got {other:?}"),
    }
    let mut too_short_payload = [0u8; 135];
    match state.strict_serialize_framed_to_slice(&mut too_short_payload) {
        Err(SerializeError::Io(err)) => assert_eq!(err.kind(), ErrorKind::WriteZero),
        other => panic!("expected WriteZero, got {other:?}"),
    }
    let oversize_tight = TightBlob(Confined::try_from(vec![0x77u8; 128]).unwrap());
    assert!(matches!(
        strict_framed_len::<_, 64>(&oversize_tight),
        Err(SerializeError::Confinement(confined::Error::Oversize {
            max_len: 64,
            ..
        }))
    ));
    assert!(matches!(
        strict_serialize_framed_to_slice::<_, 64>(
            &oversize_tight,
            &StrictFileSpec::untyped(),
            &mut [0u8; 8],
        ),
        Err(SerializeError::Confinement(confined::Error::Oversize {
            max_len: 64,
            ..
        }))
    ));
    assert!(matches!(
        strict_serialize_framed_to_slice::<_, 64>(
            &oversize_tight,
            &StrictFileSpec::untyped(),
            &mut [0u8; 130],
        ),
        Err(SerializeError::Confinement(confined::Error::Oversize {
            max_len: 64,
            ..
        }))
    ));

    // Slice and stream inspect, verify, and decode APIs roundtrip identically
    assert_eq!(
        strict_inspect_framed(framed_vec.as_slice()).unwrap(),
        disk_hdr
    );
    assert_eq!(
        strict_verify_framed::<64>(framed_vec.as_slice()).unwrap(),
        disk_hdr
    );
    assert_eq!(
        LedgerState::from_strict_framed_slice(&framed_vec).unwrap(),
        state
    );
    assert_eq!(
        LedgerState::from_strict_framed_slice_with_header(&framed_vec).unwrap(),
        (disk_hdr, state.clone())
    );
    assert_eq!(
        strict_from_framed_slice::<LedgerState, 64>(&spec, &framed_vec).unwrap(),
        (disk_hdr, state.clone())
    );
    assert_eq!(
        strict_from_framed_slice_any::<LedgerState, 128>(&framed_vec).unwrap(),
        (disk_hdr, state.clone())
    );
    assert_eq!(
        LedgerState::strict_deserialize_framed(framed_vec.as_slice()).unwrap(),
        state
    );
    assert_eq!(
        strict_deserialize_framed::<LedgerState, 64>(&spec, framed_vec.as_slice()).unwrap(),
        (disk_hdr, state.clone())
    );
    assert_eq!(
        strict_deserialize_framed_any::<LedgerState, 128>(framed_vec.as_slice()).unwrap(),
        (disk_hdr, state.clone())
    );

    // Interrupted stream reads retry cleanly during both normal decode and corruption drain
    struct InterruptedChunks<'a> {
        data: &'a [u8],
        flip: bool,
    }
    impl std::io::Read for InterruptedChunks<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.flip = !self.flip;
            if self.flip {
                return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
            }
            if self.data.is_empty() || buf.is_empty() {
                return Ok(0);
            }
            let step = buf.len().min(3).min(self.data.len());
            buf[..step].copy_from_slice(&self.data[..step]);
            self.data = &self.data[step..];
            Ok(step)
        }
    }

    assert_eq!(
        LedgerState::strict_deserialize_framed_with_header(InterruptedChunks {
            data: &framed_vec,
            flip: false,
        })
        .unwrap(),
        (disk_hdr, state)
    );
    assert_eq!(
        strict_verify_framed::<64>(InterruptedChunks {
            data: &framed_vec,
            flip: false,
        })
        .unwrap(),
        disk_hdr
    );

    // Slice vs stream error parity on corrupt bool, oversize payload, and early-decode oversize
    let mut bad_bool = framed_vec.clone();
    bad_bool[136] = 7;
    assert!(matches!(
        LedgerState::from_strict_framed_slice(&bad_bool),
        Err(FramedLoadError::ChecksumMismatch { .. })
    ));
    assert!(matches!(
        LedgerState::strict_deserialize_framed(InterruptedChunks {
            data: &bad_bool,
            flip: false,
        }),
        Err(FramedLoadError::ChecksumMismatch { .. })
    ));

    let raw8_spec = StrictFileSpec::named("Raw", "Bytes8");
    let (_, mut raw8_framed) = strict_to_framed_vec::<_, 8>(&[1u8; 8], &raw8_spec).unwrap();
    assert_eq!(
        strict_from_framed_slice::<[u8; 4], 16>(&raw8_spec, &raw8_framed),
        Err(FramedLoadError::Deserialize(
            DeserializeError::DataNotEntirelyConsumed
        ))
    );
    // Append past header.max_len (8): even when [u8; 4] finishes at byte 4, drain_to_eof and slice
    // check both enforce Confinement(Oversize { max_len: 8 })
    raw8_framed.extend_from_slice(&[0xBB; 8]);
    assert!(matches!(
        strict_from_framed_slice::<[u8; 4], 16>(&raw8_spec, &raw8_framed),
        Err(FramedLoadError::Deserialize(DeserializeError::Decode(
            DecodeError::Confinement(confined::Error::Oversize { max_len: 8, .. })
        )))
    ));
    assert!(matches!(
        strict_deserialize_framed::<[u8; 4], 16>(&raw8_spec, raw8_framed.as_slice()),
        Err(FramedLoadError::Deserialize(DeserializeError::Decode(
            DecodeError::Confinement(confined::Error::Oversize { max_len: 8, .. })
        )))
    ));
}

#[cfg(feature = "heapless")]
#[test]
fn heapless_confined_collections_file_and_framed_roundtrip() {
    use strict_files::heapless;

    #[derive(Clone, PartialEq, Eq, Debug)]
    #[derive(StrictEncode, StrictDecode, StrictSerialize, StrictDeserialize)]
    #[strict_type(max_len = 64)]
    struct EmbeddedConfig {
        ports: Confined<heapless::Vec<u16, 8>, 1, 8>,
        label: Confined<heapless::String<32>, 1, 24>,
    }

    impl StrictFileMeta for EmbeddedConfig {
        const LIB_NAME: &'static str = "Embedded";
        const TYPE_NAME: &'static str = "EmbeddedConfig";
    }

    let dir = TestDir::new("heapless");
    let raw_path = dir.path().join("embedded.bin");
    let framed_path = dir.path().join("embedded.se");

    let mut ports = heapless::Vec::<u16, 8>::new();
    ports.push(443).unwrap();
    ports.push(8443).unwrap();
    let mut label = heapless::String::<32>::new();
    label.push_str("node-alpha").unwrap();

    let cfg = EmbeddedConfig {
        ports: Confined::try_from(ports).unwrap(),
        label: Confined::try_from(label).unwrap(),
    };

    let expected_len = cfg.strict_serialized_len().unwrap();
    assert_eq!(cfg.strict_save(&raw_path).unwrap(), expected_len);
    assert_eq!(EmbeddedConfig::strict_load(&raw_path).unwrap(), cfg);

    let hdr = cfg.strict_save_framed(&framed_path).unwrap();
    assert_eq!(
        EmbeddedConfig::strict_load_framed(&framed_path).unwrap(),
        cfg
    );

    let mut stack = [0u8; 256];
    let (slice_hdr, n) = cfg.strict_serialize_framed_to_slice(&mut stack).unwrap();
    assert_eq!(slice_hdr, hdr);
    assert_eq!(n, STRICT_FILE_HEADER_LEN + expected_len);
    assert_eq!(
        EmbeddedConfig::from_strict_framed_slice(&stack[..n]).unwrap(),
        cfg
    );
    dir.assert_no_temp_files();
}

#[test]
fn deterministic_prng_fuzz_framed_slice_and_stream_invariants() {
    fn assert_framed_equiv<T: PartialEq + core::fmt::Debug>(
        lhs: &Result<(StrictFileHeader, T), FramedLoadError>,
        rhs: &Result<(StrictFileHeader, T), FramedLoadError>,
    ) {
        match (lhs, rhs) {
            (
                Err(FramedLoadError::Deserialize(DeserializeError::Decode(DecodeError::Io(a)))),
                Err(FramedLoadError::Deserialize(DeserializeError::Decode(DecodeError::Io(b)))),
            ) => assert_eq!(a.kind(), b.kind()),
            _ => assert_eq!(lhs, rhs),
        }
    }

    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let spec = LedgerState::strict_file_spec();
    let base = LedgerState {
        epoch: 0x0102_0304_0506_0708,
        active: false,
        digest: [0xA1, 0xB2, 0xC3, 0xD4],
    };
    let (base_hdr, base_framed) = base.to_strict_framed_vec().unwrap();

    for iter in 0..1024usize {
        let len = (next_u64() as usize) % 220;
        let mut buf = vec![0u8; len];
        for chunk in buf.chunks_mut(8) {
            let bytes = next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }

        // Arbitrary random buffers must never panic and slice/stream framed loaders must agree
        let _ = strict_inspect_framed(buf.as_slice());
        let _ = strict_verify_framed::<64>(buf.as_slice());
        assert_framed_equiv(
            &LedgerState::from_strict_framed_slice_with_header(&buf),
            &LedgerState::strict_deserialize_framed_with_header(buf.as_slice()),
        );

        // Single-bit and truncation mutations of a valid framed buffer must never decode as Ok
        let mut mutated = base_framed.clone();
        if iter % 4 == 0 {
            let trunc = iter % mutated.len();
            mutated.truncate(trunc);
        } else {
            let pos = (next_u64() as usize) % mutated.len();
            let bit = 1u8 << ((next_u64() as u32) & 7);
            mutated[pos] ^= bit;
        }
        let slice_res = strict_from_framed_slice::<LedgerState, 64>(&spec, &mutated);
        let stream_res = strict_deserialize_framed::<LedgerState, 64>(&spec, mutated.as_slice());
        assert!(
            slice_res.is_err(),
            "mutated frame unexpectedly succeeded on iteration {iter}"
        );
        assert!(
            stream_res.is_err(),
            "mutated stream unexpectedly succeeded on iteration {iter}"
        );
        assert_framed_equiv(&slice_res, &stream_res);
    }

    assert_eq!(
        LedgerState::from_strict_framed_slice_with_header(&base_framed).unwrap(),
        (base_hdr, base)
    );
}
