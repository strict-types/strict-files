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

#![forbid(unsafe_code)]
#![deny(
    non_upper_case_globals,
    non_camel_case_types,
    non_snake_case,
    unused_mut,
    unused_imports,
    dead_code,
    missing_docs
)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! Deterministic, confined file persistence for strict-encoded data structures.
//!
//! `strict_files` provides atomic file saving, bounded file loading, and optional 128-byte
//! self-describing checksummed file framing built on top of [`strict_encoding`]:
//!
//! - [`StrictFileSave`] and [`StrictFileLoad`]: extension traits automatically implemented for all
//!   types implementing [`StrictSerialize`] and [`StrictDeserialize`], enforcing the type's
//!   [`StrictSerialize::MaxLen`] bound on every file save and load without repeating or mismatching
//!   size limits at call sites, including explicit overwrite control via
//!   [`StrictFileSave::strict_save_to`] / [`StrictFileSave::strict_serialize_to_path`].
//! - [`strict_save`], [`strict_save_new`], [`strict_save_to`], and [`strict_load`]: standalone raw
//!   persistence functions accepting an explicit `const MAX: usize` bound for ad-hoc or foreign
//!   types implementing [`StrictEncode`] / [`StrictDecode`].
//! - [`StrictFileHeader`], [`StrictFileSpec`], [`StrictFileMeta`], [`StrictFramedSave`], and
//!   [`StrictFramedLoad`]: fixed 128-byte header framing with 4-byte magic (`"SE\0\0"`), `max_len`,
//!   26-byte library and type names, 32-byte `SemId`, and full-file SHA-256 integrity verification
//!   for files, in-memory byte slices/buffers, and streams, accompanied by standalone
//!   [`strict_save_framed`], [`strict_save_framed_new`], [`strict_save_framed_to`],
//!   [`strict_framed_len`], [`strict_serialize_framed_to_slice`], [`strict_to_framed_vec`],
//!   [`strict_load_framed`], [`strict_load_framed_any`], [`strict_from_framed_slice`],
//!   [`strict_from_framed_slice_any`], [`strict_deserialize_framed`],
//!   [`strict_deserialize_framed_any`], [`strict_inspect_file`], [`strict_inspect_framed`],
//!   [`strict_verify_file`], and [`strict_verify_framed`].
//!
//! # Examples
//!
//! Raw confined persistence:
//!
//! ```
//! use strict_encoding::{StrictDecode, StrictDeserialize, StrictEncode, StrictSerialize};
//! use strict_files::{StrictFileLoad, StrictFileSave};
//!
//! #[derive(Clone, PartialEq, Eq, Debug)]
//! #[derive(StrictEncode, StrictDecode, StrictSerialize, StrictDeserialize)]
//! #[strict_type(max_len = 64)]
//! struct Record {
//!     version: u16,
//!     payload: [u8; 4],
//! }
//!
//! let path =
//!     std::env::temp_dir().join(format!("strict_files_doctest_{}.bin", std::process::id()));
//! let rec = Record {
//!     version: 1,
//!     payload: [0xDE, 0xAD, 0xBE, 0xEF],
//! };
//!
//! rec.strict_save(&path).unwrap();
//! let loaded = Record::strict_load(&path).unwrap();
//! assert_eq!(loaded, rec);
//!
//! let _ = std::fs::remove_file(&path);
//! ```
//!
//! Self-describing framed persistence with [`StrictFileHeader`] and SHA-256 checksum verification:
//!
//! ```
//! use strict_encoding::{StrictDecode, StrictDeserialize, StrictEncode, StrictSerialize};
//! use strict_files::{
//!     StrictFileMeta, StrictFramedLoad, StrictFramedSave, strict_inspect_file, strict_verify_file,
//! };
//!
//! #[derive(Clone, PartialEq, Eq, Debug)]
//! #[derive(StrictEncode, StrictDecode, StrictSerialize, StrictDeserialize)]
//! #[strict_type(max_len = 64)]
//! struct Snapshot {
//!     epoch: u64,
//!     root: [u8; 4],
//! }
//!
//! impl StrictFileMeta for Snapshot {
//!     const LIB_NAME: &'static str = "Consensus";
//!     const TYPE_NAME: &'static str = "Snapshot";
//! }
//!
//! let path = std::env::temp_dir().join(format!(
//!     "strict_files_framed_doctest_{}.se",
//!     std::process::id()
//! ));
//! let snap = Snapshot {
//!     epoch: 42,
//!     root: [1, 2, 3, 4],
//! };
//!
//! let saved_hdr = snap.strict_save_framed(&path).unwrap();
//! assert_eq!(saved_hdr.lib_name_str().unwrap(), "Consensus");
//! assert_eq!(saved_hdr.type_name_str().unwrap(), "Snapshot");
//!
//! let inspected = strict_inspect_file(&path).unwrap();
//! assert_eq!(inspected, saved_hdr);
//! assert_eq!(strict_verify_file::<64>(&path).unwrap(), saved_hdr);
//!
//! let loaded = Snapshot::strict_load_framed(&path).unwrap();
//! assert_eq!(loaded, snap);
//!
//! let _ = std::fs::remove_file(&path);
//! ```

pub extern crate strict_encoding;

mod header;

use core::sync::atomic::{AtomicU64, Ordering};
use std::fs;
use std::io::{self, Seek as _};
use std::path::{Path, PathBuf};

pub use amplify::Bytes32;
#[cfg(feature = "heapless")]
#[cfg_attr(docsrs, doc(cfg(feature = "heapless")))]
pub use amplify::confined::heapless;
use cypherhash::Sha256;
pub use header::{
    FramedLoadError, HeaderNameError, HeaderNameField, STRICT_FILE_HEADER_LEN, STRICT_FILE_MAGIC,
    STRICT_FILE_NAME_LEN, StrictFileHeader, StrictFileSpec,
};
use strict_encoding::StdIo;
use strict_encoding::amplify_io::traits::{Read as IoRead, Write as IoWrite};
#[cfg(feature = "derive")]
#[cfg_attr(docsrs, doc(cfg(feature = "derive")))]
pub use strict_encoding::derive;
pub use strict_encoding::{
    ConfinedIoError, DecodeError, DeserializeError, ErrorKind, IoError, MaxLen, ReadRaw,
    SerializeError, SerializedBytes, StrictDecode, StrictDeserialize, StrictEncode, StrictMaxLen,
    StrictReader, StrictSerialize, StrictWriter, WriteRaw, amplify_io, confined_io,
};

use crate::header::HEADER_CHECKSUM_OFFSET;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Maximum UTF-8 byte prefix taken from the target filename when forming a sibling temporary
/// filename (`.{stem}.strict-tmp.{pid}.{seq}`), keeping temporary names well below 255-byte
/// `NAME_MAX` filesystem limits.
const MAX_TMP_STEM_BYTES: usize = 128;

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn armed(path: PathBuf) -> Self { Self { path: Some(path) } }

    fn disarm(&mut self) { self.path = None; }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

fn has_trailing_separator(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    bytes.ends_with(b"/") || (cfg!(windows) && bytes.ends_with(b"\\"))
}

fn prepare_target_path(path: &Path) -> io::Result<(&Path, String)> {
    if has_trailing_separator(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target file path must not end with a directory separator",
        ));
    }
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "target path does not specify a file name",
        )
    })?;
    if fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir()) {
        return Err(io::Error::new(
            io::ErrorKind::IsADirectory,
            "target path is a directory",
        ));
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let lossy = file_name.to_string_lossy();
    let mut end = lossy.len().min(MAX_TMP_STEM_BYTES);
    while end > 0 && !lossy.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = &lossy[..end];
    let stem = if prefix.is_empty() { "data" } else { prefix };
    Ok((parent, stem.to_owned()))
}

fn create_temp_sibling(path: &Path) -> io::Result<(PathBuf, fs::File)> {
    let (parent, stem) = prepare_target_path(path)?;
    let pid = std::process::id();

    loop {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{stem}.strict-tmp.{pid}.{seq}"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => return Ok((candidate, f)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
}

fn write_temp_sibling<T, M>(
    value: &T,
    path: &Path,
) -> Result<(PathBuf, TempFileGuard, usize), SerializeError>
where
    T: StrictEncode + ?Sized,
    M: StrictMaxLen,
{
    let (tmp_path, file) = create_temp_sibling(path)?;
    let guard = TempFileGuard::armed(tmp_path.clone());
    let mut writer = io::BufWriter::new(file);
    let written = M::serialize_io(value, &mut writer)?;
    writer.flush()?;
    let file = writer.into_inner().map_err(|e| e.into_error())?;
    file.sync_all()?;
    drop(file);

    Ok((tmp_path, guard, written))
}

struct HashingWriter<'a, W> {
    inner: &'a mut W,
    hasher: &'a mut Sha256,
}

impl<W: IoWrite> IoWrite for HashingWriter<'_, W> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> Result<usize, IoError> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    #[inline]
    fn write_all(&mut self, buf: &[u8]) -> Result<(), IoError> {
        self.inner.write_all(buf)?;
        self.hasher.update(buf);
        Ok(())
    }

    #[inline]
    fn flush(&mut self) -> Result<(), IoError> { self.inner.flush() }
}

fn write_temp_sibling_framed<T, M>(
    value: &T,
    spec: &StrictFileSpec,
    path: &Path,
) -> Result<(PathBuf, TempFileGuard, StrictFileHeader), SerializeError>
where
    T: StrictEncode + ?Sized,
    M: StrictMaxLen,
{
    let max_len = u64::try_from(M::MAX_LEN)
        .expect("confined serialization larger than u64::MAX must not exist");

    let (tmp_path, file) = create_temp_sibling(path)?;
    let guard = TempFileGuard::armed(tmp_path.clone());

    let mut header = StrictFileHeader {
        magic: spec.magic,
        max_len,
        lib_name: spec.lib_name,
        type_name: spec.type_name,
        sem_id: spec.sem_id,
        checksum: Bytes32::zero(),
    };
    let initial_bytes = header.to_bytes();

    let mut hasher = Sha256::new();
    hasher.update(&initial_bytes[..HEADER_CHECKSUM_OFFSET]);

    let mut writer = io::BufWriter::new(file);
    writer.write_all(&initial_bytes)?;
    {
        let mut hashing = HashingWriter {
            inner: &mut writer,
            hasher: &mut hasher,
        };
        M::serialize_io(value, &mut hashing)?;
    }
    writer.flush()?;

    let mut file = writer.into_inner().map_err(|e| e.into_error())?;
    header.checksum = Bytes32::from_array(hasher.finalize());
    file.seek(io::SeekFrom::Start(HEADER_CHECKSUM_OFFSET as u64))?;
    file.write_all(header.checksum.as_slice())?;
    file.sync_all()?;
    drop(file);

    Ok((tmp_path, guard, header))
}

fn copy_temp_to_new(tmp_path: &Path, path: &Path) -> io::Result<()> {
    let mut dst = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    let mut dst_guard = TempFileGuard::armed(path.to_path_buf());
    let mut src = fs::File::open(tmp_path)?;
    io::copy(&mut src, &mut dst)?;
    dst.sync_all()?;
    drop(dst);
    dst_guard.disarm();
    Ok(())
}

fn commit_temp_overwrite(
    tmp_path: &Path,
    guard: &mut TempFileGuard,
    path: &Path,
) -> io::Result<()> {
    fs::rename(tmp_path, path)?;
    guard.disarm();
    Ok(())
}

fn commit_temp_new(tmp_path: &Path, path: &Path) -> io::Result<()> {
    match fs::hard_link(tmp_path, path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::Unsupported => copy_temp_to_new(tmp_path, path),
        Err(err) => Err(err),
    }
}

fn save_bounded<T, M>(value: &T, path: &Path) -> Result<usize, SerializeError>
where
    T: StrictEncode + ?Sized,
    M: StrictMaxLen,
{
    let (tmp_path, mut guard, written) = write_temp_sibling::<T, M>(value, path)?;
    commit_temp_overwrite(&tmp_path, &mut guard, path)?;
    Ok(written)
}

fn save_new_bounded<T, M>(value: &T, path: &Path) -> Result<usize, SerializeError>
where
    T: StrictEncode + ?Sized,
    M: StrictMaxLen,
{
    if fs::symlink_metadata(path).is_ok() {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
    }
    let (tmp_path, _guard, written) = write_temp_sibling::<T, M>(value, path)?;
    commit_temp_new(&tmp_path, path)?;
    Ok(written)
}

fn save_to_bounded<T, M>(value: &T, path: &Path, overwrite: bool) -> Result<usize, SerializeError>
where
    T: StrictEncode + ?Sized,
    M: StrictMaxLen,
{
    if overwrite {
        save_bounded::<T, M>(value, path)
    } else {
        save_new_bounded::<T, M>(value, path)
    }
}

fn deserialize_io<T, M>(mut read: impl IoRead) -> Result<T, DeserializeError>
where
    T: StrictDecode,
    M: StrictMaxLen,
{
    let val = M::decode_stream_io(&mut read)?;
    let mut probe = [0u8; 1];
    loop {
        match read.read(&mut probe) {
            Ok(0) => return Ok(val),
            Ok(_) => return Err(DeserializeError::DataNotEntirelyConsumed),
            Err(ref err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
}

fn load_bounded<T, M>(path: &Path) -> Result<T, DeserializeError>
where
    T: StrictDecode,
    M: StrictMaxLen,
{
    let file = fs::File::open(path)?;
    let reader = io::BufReader::new(file);
    deserialize_io::<T, M>(reader)
}

fn save_framed_bounded<T, M>(
    value: &T,
    spec: &StrictFileSpec,
    path: &Path,
) -> Result<StrictFileHeader, SerializeError>
where
    T: StrictEncode + ?Sized,
    M: StrictMaxLen,
{
    let (tmp_path, mut guard, header) = write_temp_sibling_framed::<T, M>(value, spec, path)?;
    commit_temp_overwrite(&tmp_path, &mut guard, path)?;
    Ok(header)
}

fn save_framed_new_bounded<T, M>(
    value: &T,
    spec: &StrictFileSpec,
    path: &Path,
) -> Result<StrictFileHeader, SerializeError>
where
    T: StrictEncode + ?Sized,
    M: StrictMaxLen,
{
    if fs::symlink_metadata(path).is_ok() {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
    }
    let (tmp_path, _guard, header) = write_temp_sibling_framed::<T, M>(value, spec, path)?;
    commit_temp_new(&tmp_path, path)?;
    Ok(header)
}

fn save_framed_to_bounded<T, M>(
    value: &T,
    spec: &StrictFileSpec,
    path: &Path,
    overwrite: bool,
) -> Result<StrictFileHeader, SerializeError>
where
    T: StrictEncode + ?Sized,
    M: StrictMaxLen,
{
    if overwrite {
        save_framed_bounded::<T, M>(value, spec, path)
    } else {
        save_framed_new_bounded::<T, M>(value, spec, path)
    }
}

fn framed_len_bounded<T, M>(value: &T) -> Result<usize, SerializeError>
where
    T: StrictEncode + ?Sized,
    M: StrictMaxLen,
{
    let payload_len = M::serialized_len(value)?;
    STRICT_FILE_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| IoError::from_kind(ErrorKind::OutOfMemory).into())
}

fn serialize_framed_to_slice_bounded<T, M>(
    value: &T,
    spec: &StrictFileSpec,
    buf: &mut [u8],
) -> Result<(StrictFileHeader, usize), SerializeError>
where
    T: StrictEncode + ?Sized,
    M: StrictMaxLen,
{
    let max_len = u64::try_from(M::MAX_LEN)
        .expect("confined serialization larger than u64::MAX must not exist");
    if buf.len() < STRICT_FILE_HEADER_LEN {
        M::serialized_len(value)?;
        return Err(IoError::from_kind(ErrorKind::WriteZero).into());
    }
    let (hdr_slot, payload_slot) = buf.split_at_mut(STRICT_FILE_HEADER_LEN);
    let payload_len = match M::serialize_io(value, &mut *payload_slot) {
        Ok(len) => len,
        Err(SerializeError::Io(err)) if err.kind() == ErrorKind::WriteZero => {
            M::serialized_len(value)?;
            return Err(SerializeError::Io(err));
        }
        Err(err) => return Err(err),
    };
    let header = StrictFileHeader::new(spec, max_len, &payload_slot[..payload_len]);
    hdr_slot.copy_from_slice(&header.to_bytes());
    Ok((header, STRICT_FILE_HEADER_LEN + payload_len))
}

fn to_framed_vec_bounded<T, M>(
    value: &T,
    spec: &StrictFileSpec,
) -> Result<(StrictFileHeader, Vec<u8>), SerializeError>
where
    T: StrictEncode + ?Sized,
    M: StrictMaxLen,
{
    let total_len = framed_len_bounded::<T, M>(value)?;
    let mut out = Vec::new();
    out.try_reserve_exact(total_len)
        .map_err(|_| IoError::from_kind(ErrorKind::OutOfMemory))?;
    out.resize(total_len, 0);
    let (header, written) = serialize_framed_to_slice_bounded::<T, M>(value, spec, &mut out)?;
    debug_assert_eq!(written, total_len);
    out.truncate(written);
    Ok((header, out))
}

fn read_and_validate_header(
    reader: &mut impl IoRead,
    expected_magic: [u8; 4],
    spec: Option<&StrictFileSpec>,
) -> Result<(StrictFileHeader, [u8; STRICT_FILE_HEADER_LEN]), FramedLoadError> {
    let mut header_bytes = [0u8; STRICT_FILE_HEADER_LEN];
    reader.read_exact(&mut header_bytes[..4])?;
    let found_magic = [
        header_bytes[0],
        header_bytes[1],
        header_bytes[2],
        header_bytes[3],
    ];
    if found_magic != expected_magic {
        return Err(FramedLoadError::BadMagic {
            expected: expected_magic,
            found: found_magic,
        });
    }
    reader.read_exact(&mut header_bytes[4..])?;

    let header = StrictFileHeader::from_bytes(&header_bytes);
    header
        .validate_names()
        .map_err(|(field, error)| FramedLoadError::InvalidHeaderName { field, error })?;

    if let Some(spec) = spec {
        if header.lib_name != spec.lib_name {
            return Err(FramedLoadError::LibNameMismatch {
                expected: spec.lib_name,
                found: header.lib_name,
            });
        }
        if header.type_name != spec.type_name {
            return Err(FramedLoadError::TypeNameMismatch {
                expected: spec.type_name,
                found: header.type_name,
            });
        }
        if header.sem_id != spec.sem_id {
            return Err(FramedLoadError::SemIdMismatch {
                expected: spec.sem_id,
                found: header.sem_id,
            });
        }
    }

    Ok((header, header_bytes))
}

struct PayloadHashReader<'a, R> {
    inner: &'a mut R,
    hasher: Sha256,
    bytes_read: usize,
    header_max: usize,
}

impl<'a, R: IoRead> PayloadHashReader<'a, R> {
    fn new(
        inner: &'a mut R,
        header_bytes: &[u8; STRICT_FILE_HEADER_LEN],
        header_max: usize,
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(&header_bytes[..HEADER_CHECKSUM_OFFSET]);
        Self {
            inner,
            hasher,
            bytes_read: 0,
            header_max,
        }
    }

    fn drain_to_eof(&mut self) -> Result<(), IoError> {
        let mut scratch = [0u8; 1024];
        loop {
            match self.read(&mut scratch) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(ref err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

impl<R: IoRead> IoRead for PayloadHashReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
        if buf.is_empty() {
            return Ok(0);
        }
        let limit = self
            .header_max
            .saturating_sub(self.bytes_read)
            .saturating_add(1);
        let cap = buf.len().min(limit);
        let n = self.inner.read(&mut buf[..cap])?;
        if n == 0 {
            return Ok(0);
        }
        let next = self.bytes_read.saturating_add(n);
        if next > self.header_max {
            return Err(ConfinedIoError::Oversize {
                count: next,
                max: self.header_max,
            }
            .into());
        }
        self.bytes_read = next;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

fn check_effective_max(
    header: &StrictFileHeader,
    max_len: usize,
) -> Result<usize, FramedLoadError> {
    let reader_max_u64 = u64::try_from(max_len).unwrap_or(u64::MAX);
    if header.max_len > reader_max_u64 {
        return Err(FramedLoadError::MaxLenExceeded {
            header_max_len: header.max_len,
            max_len,
        });
    }
    Ok(usize::try_from(header.max_len).unwrap_or(max_len))
}

fn from_framed_slice_bounded<T, M>(
    spec: Option<&StrictFileSpec>,
    mut data: &[u8],
) -> Result<(StrictFileHeader, T), FramedLoadError>
where
    T: StrictDecode,
    M: StrictMaxLen,
{
    let expected_magic = spec.map_or(STRICT_FILE_MAGIC, |s| s.magic);
    let (header, _) = read_and_validate_header(&mut data, expected_magic, spec)?;
    let effective_max = check_effective_max(&header, M::MAX_LEN)?;
    if data.len() > effective_max {
        return Err(
            DecodeError::Confinement(amplify::confined::Error::Oversize {
                len: data.len(),
                max_len: effective_max,
            })
            .into(),
        );
    }
    let found = header.compute_checksum(data);
    if found != header.checksum {
        return Err(FramedLoadError::ChecksumMismatch {
            expected: header.checksum,
            found,
        });
    }
    let val = M::from_serialized_slice::<T>(data)?;
    Ok((header, val))
}

fn load_framed_io<T, M>(
    spec: Option<&StrictFileSpec>,
    mut reader: impl IoRead,
) -> Result<(StrictFileHeader, T), FramedLoadError>
where
    T: StrictDecode,
    M: StrictMaxLen,
{
    let expected_magic = spec.map_or(STRICT_FILE_MAGIC, |s| s.magic);
    let (header, header_bytes) = read_and_validate_header(&mut reader, expected_magic, spec)?;
    let effective_max = check_effective_max(&header, M::MAX_LEN)?;

    let mut payload_reader = PayloadHashReader::new(&mut reader, &header_bytes, effective_max);
    match deserialize_io::<T, M>(&mut payload_reader) {
        Ok(value) => {
            let found = Bytes32::from_array(payload_reader.hasher.finalize());
            if found != header.checksum {
                return Err(FramedLoadError::ChecksumMismatch {
                    expected: header.checksum,
                    found,
                });
            }
            Ok((header, value))
        }
        Err(err) => {
            if matches!(err, DeserializeError::Decode(DecodeError::Confinement(_))) {
                return Err(err.into());
            }
            match payload_reader.drain_to_eof() {
                Ok(()) => {
                    let found = Bytes32::from_array(payload_reader.hasher.finalize());
                    if found != header.checksum {
                        return Err(FramedLoadError::ChecksumMismatch {
                            expected: header.checksum,
                            found,
                        });
                    }
                }
                Err(drain_err) => {
                    if let DecodeError::Confinement(conf) = DecodeError::from(drain_err) {
                        return Err(DecodeError::Confinement(conf).into());
                    }
                }
            }
            Err(err.into())
        }
    }
}

fn load_framed_bounded<T, M>(
    spec: Option<&StrictFileSpec>,
    path: &Path,
) -> Result<(StrictFileHeader, T), FramedLoadError>
where
    T: StrictDecode,
    M: StrictMaxLen,
{
    let file = fs::File::open(path)?;
    load_framed_io::<T, M>(spec, io::BufReader::new(file))
}

fn inspect_framed_io(mut reader: impl IoRead) -> Result<StrictFileHeader, FramedLoadError> {
    let (header, _) = read_and_validate_header(&mut reader, STRICT_FILE_MAGIC, None)?;
    Ok(header)
}

fn verify_framed_io<const MAX: usize>(
    mut reader: impl IoRead,
) -> Result<StrictFileHeader, FramedLoadError> {
    let (header, header_bytes) = read_and_validate_header(&mut reader, STRICT_FILE_MAGIC, None)?;
    let effective_max = check_effective_max(&header, MAX)?;

    let mut payload_reader = PayloadHashReader::new(&mut reader, &header_bytes, effective_max);
    payload_reader.drain_to_eof()?;
    let found = Bytes32::from_array(payload_reader.hasher.finalize());
    if found != header.checksum {
        return Err(FramedLoadError::ChecksumMismatch {
            expected: header.checksum,
            found,
        });
    }
    Ok(header)
}

/// Atomically encodes `value` to a file at `path`, enforcing a `MAX`-byte limit and returning the
/// exact number of bytes written.
///
/// Writes to a sibling temporary file in the same directory, flushes and `sync_all`s the file
/// contents, and atomically renames it over `path`. If encoding or confinement fails mid-stream,
/// any existing file at `path` remains untouched and the temporary file is removed.
///
/// Note that atomic `rename` replaces a symlink at `path` rather than writing through it; use
/// [`StrictSerialize::strict_serialize`] directly when writing to pipes, device nodes, or
/// non-regular streams.
pub fn strict_save<T, const MAX: usize>(
    value: &T,
    path: impl AsRef<Path>,
) -> Result<usize, SerializeError>
where
    T: StrictEncode + ?Sized,
{
    save_bounded::<T, MaxLen<MAX>>(value, path.as_ref())
}

/// Atomically encodes `value` to a newly created file at `path`, enforcing a `MAX`-byte limit,
/// returning the exact number of bytes written, and failing with [`ErrorKind::AlreadyExists`] if
/// `path` already exists.
///
/// Encodes and `sync_all`s a sibling temporary file before linking it at `path`, ensuring
/// concurrent readers never observe partial data and failed encodings never leave an empty or
/// truncated file at `path`.
pub fn strict_save_new<T, const MAX: usize>(
    value: &T,
    path: impl AsRef<Path>,
) -> Result<usize, SerializeError>
where
    T: StrictEncode + ?Sized,
{
    save_new_bounded::<T, MaxLen<MAX>>(value, path.as_ref())
}

/// Atomically encodes `value` to `path` within `MAX` bytes and returns the exact number of bytes
/// written, either replacing an existing file when `overwrite` is `true` ([`strict_save`]) or
/// requiring exclusive creation when `overwrite` is `false` ([`strict_save_new`]).
pub fn strict_save_to<T, const MAX: usize>(
    value: &T,
    path: impl AsRef<Path>,
    overwrite: bool,
) -> Result<usize, SerializeError>
where
    T: StrictEncode + ?Sized,
{
    save_to_bounded::<T, MaxLen<MAX>>(value, path.as_ref(), overwrite)
}

/// Decodes `T` from the file at `path` within `MAX` bytes, verifying the file reaches EOF
/// immediately after the decoded value.
///
/// Returns [`DeserializeError::DataNotEntirelyConsumed`] if trailing bytes remain in the file.
pub fn strict_load<T, const MAX: usize>(path: impl AsRef<Path>) -> Result<T, DeserializeError>
where T: StrictDecode {
    load_bounded::<T, MaxLen<MAX>>(path.as_ref())
}

/// Atomically encodes `value` preceded by a 128-byte [`StrictFileHeader`] (with SHA-256 checksum)
/// to `path`, enforcing a `MAX`-byte payload limit.
pub fn strict_save_framed<T, const MAX: usize>(
    value: &T,
    spec: &StrictFileSpec,
    path: impl AsRef<Path>,
) -> Result<StrictFileHeader, SerializeError>
where
    T: StrictEncode + ?Sized,
{
    save_framed_bounded::<T, MaxLen<MAX>>(value, spec, path.as_ref())
}

/// Atomically encodes `value` preceded by a 128-byte [`StrictFileHeader`] (with SHA-256 checksum)
/// to a newly created file at `path`, enforcing a `MAX`-byte payload limit and failing with
/// [`ErrorKind::AlreadyExists`] if `path` already exists.
pub fn strict_save_framed_new<T, const MAX: usize>(
    value: &T,
    spec: &StrictFileSpec,
    path: impl AsRef<Path>,
) -> Result<StrictFileHeader, SerializeError>
where
    T: StrictEncode + ?Sized,
{
    save_framed_new_bounded::<T, MaxLen<MAX>>(value, spec, path.as_ref())
}

/// Atomically encodes `value` preceded by a 128-byte [`StrictFileHeader`] (with SHA-256 checksum)
/// to `path` within `MAX` payload bytes, overwriting when `overwrite` is `true` or failing with
/// [`ErrorKind::AlreadyExists`] when `overwrite` is `false`.
pub fn strict_save_framed_to<T, const MAX: usize>(
    value: &T,
    spec: &StrictFileSpec,
    path: impl AsRef<Path>,
    overwrite: bool,
) -> Result<StrictFileHeader, SerializeError>
where
    T: StrictEncode + ?Sized,
{
    save_framed_to_bounded::<T, MaxLen<MAX>>(value, spec, path.as_ref(), overwrite)
}

/// Computes the total framed byte length (`128` + payload bytes) of `value` within `MAX` payload
/// bytes without allocating or touching the filesystem.
pub fn strict_framed_len<T, const MAX: usize>(value: &T) -> Result<usize, SerializeError>
where T: StrictEncode + ?Sized {
    framed_len_bounded::<T, MaxLen<MAX>>(value)
}

/// Encodes `value` preceded by a 128-byte [`StrictFileHeader`] (with SHA-256 checksum) directly
/// into `buf` within `MAX` payload bytes without heap allocation, returning the computed header
/// and total bytes written (`128` + payload length).
///
/// Returns [`SerializeError::Confinement`] if `value` exceeds `MAX` bytes, or
/// [`SerializeError::Io`] ([`ErrorKind::WriteZero`]) if `buf` cannot hold the framed output.
pub fn strict_serialize_framed_to_slice<T, const MAX: usize>(
    value: &T,
    spec: &StrictFileSpec,
    buf: &mut [u8],
) -> Result<(StrictFileHeader, usize), SerializeError>
where
    T: StrictEncode + ?Sized,
{
    serialize_framed_to_slice_bounded::<T, MaxLen<MAX>>(value, spec, buf)
}

/// Encodes `value` preceded by a 128-byte [`StrictFileHeader`] (with SHA-256 checksum) into a
/// newly allocated `Vec<u8>` within `MAX` payload bytes.
pub fn strict_to_framed_vec<T, const MAX: usize>(
    value: &T,
    spec: &StrictFileSpec,
) -> Result<(StrictFileHeader, Vec<u8>), SerializeError>
where
    T: StrictEncode + ?Sized,
{
    to_framed_vec_bounded::<T, MaxLen<MAX>>(value, spec)
}

/// Loads `T` from a header-framed strict file at `path` within `MAX` payload bytes, verifying
/// `spec` (`magic`, `lib_name`, `type_name`, `sem_id`), `header.max_len <= MAX`, trailing-byte
/// absence, and the full-file SHA-256 checksum.
pub fn strict_load_framed<T, const MAX: usize>(
    spec: &StrictFileSpec,
    path: impl AsRef<Path>,
) -> Result<(StrictFileHeader, T), FramedLoadError>
where
    T: StrictDecode,
{
    load_framed_bounded::<T, MaxLen<MAX>>(Some(spec), path.as_ref())
}

/// Loads `T` and its [`StrictFileHeader`] from a framed strict file at `path` within `MAX` payload
/// bytes, verifying [`STRICT_FILE_MAGIC`], header name validity, `header.max_len <= MAX`,
/// trailing-byte absence, and the full-file SHA-256 checksum without restricting `lib_name`,
/// `type_name`, or `sem_id`.
pub fn strict_load_framed_any<T, const MAX: usize>(
    path: impl AsRef<Path>,
) -> Result<(StrictFileHeader, T), FramedLoadError>
where T: StrictDecode {
    load_framed_bounded::<T, MaxLen<MAX>>(None, path.as_ref())
}

/// Decodes `T` from an in-memory framed byte slice within `MAX` payload bytes, verifying `spec`
/// (`magic`, `lib_name`, `type_name`, `sem_id`), `header.max_len <= MAX`, full-frame SHA-256
/// checksum, and trailing-byte absence.
pub fn strict_from_framed_slice<T, const MAX: usize>(
    spec: &StrictFileSpec,
    data: &[u8],
) -> Result<(StrictFileHeader, T), FramedLoadError>
where
    T: StrictDecode,
{
    from_framed_slice_bounded::<T, MaxLen<MAX>>(Some(spec), data)
}

/// Decodes `T` and its [`StrictFileHeader`] from an in-memory framed byte slice within `MAX`
/// payload bytes, verifying [`STRICT_FILE_MAGIC`], header name validity, `header.max_len <= MAX`,
/// full-frame SHA-256 checksum, and trailing-byte absence without restricting `lib_name`,
/// `type_name`, or `sem_id`.
pub fn strict_from_framed_slice_any<T, const MAX: usize>(
    data: &[u8],
) -> Result<(StrictFileHeader, T), FramedLoadError>
where T: StrictDecode {
    from_framed_slice_bounded::<T, MaxLen<MAX>>(None, data)
}

/// Deserializes `T` from a framed [`std::io::Read`] stream within `MAX` payload bytes, verifying
/// `spec`, `header.max_len <= MAX`, clean EOF, and the SHA-256 checksum.
pub fn strict_deserialize_framed<T, const MAX: usize>(
    spec: &StrictFileSpec,
    read: impl io::Read,
) -> Result<(StrictFileHeader, T), FramedLoadError>
where
    T: StrictDecode,
{
    load_framed_io::<T, MaxLen<MAX>>(Some(spec), StdIo::new(read))
}

/// Deserializes `T` and its [`StrictFileHeader`] from a framed [`std::io::Read`] stream within
/// `MAX` payload bytes, verifying [`STRICT_FILE_MAGIC`], header name validity,
/// `header.max_len <= MAX`, clean EOF, and the SHA-256 checksum without restricting `lib_name`,
/// `type_name`, or `sem_id`.
pub fn strict_deserialize_framed_any<T, const MAX: usize>(
    read: impl io::Read,
) -> Result<(StrictFileHeader, T), FramedLoadError>
where T: StrictDecode {
    load_framed_io::<T, MaxLen<MAX>>(None, StdIo::new(read))
}

/// Reads and validates the 128-byte [`StrictFileHeader`] from `path` (checking
/// [`STRICT_FILE_MAGIC`] and ASCII name slots) without reading or decoding the payload.
pub fn strict_inspect_file(path: impl AsRef<Path>) -> Result<StrictFileHeader, FramedLoadError> {
    let file = fs::File::open(path)?;
    inspect_framed_io(file)
}

/// Reads and validates the 128-byte [`StrictFileHeader`] from a [`std::io::Read`] stream (checking
/// [`STRICT_FILE_MAGIC`] and ASCII name slots) without reading or decoding the payload.
pub fn strict_inspect_framed(read: impl io::Read) -> Result<StrictFileHeader, FramedLoadError> {
    inspect_framed_io(StdIo::new(read))
}

/// Verifies the 128-byte [`StrictFileHeader`] and full-file SHA-256 checksum of `path` within
/// `MAX` payload bytes without requiring knowledge of the Rust payload type.
pub fn strict_verify_file<const MAX: usize>(
    path: impl AsRef<Path>,
) -> Result<StrictFileHeader, FramedLoadError> {
    let file = fs::File::open(path)?;
    verify_framed_io::<MAX>(io::BufReader::new(file))
}

/// Verifies the 128-byte [`StrictFileHeader`] and full-stream SHA-256 checksum from `read` within
/// `MAX` payload bytes without requiring knowledge of the Rust payload type.
pub fn strict_verify_framed<const MAX: usize>(
    read: impl io::Read,
) -> Result<StrictFileHeader, FramedLoadError> {
    verify_framed_io::<MAX>(StdIo::new(read))
}

/// Confined atomic file serialization bounded by [`StrictSerialize::MaxLen`].
///
/// Blanket-implemented for every [`StrictSerialize`] type so every file save automatically enforces
/// `<Self as StrictSerialize>::MaxLen` without repeating turbofish parameters at call sites.
pub trait StrictFileSave: StrictSerialize {
    /// Atomically serializes `self` to a file at `path`, enforcing [`StrictSerialize::MaxLen`] and
    /// returning the exact number of bytes written.
    ///
    /// Writes to a sibling temporary file in the target directory, flushes and `sync_all`s the
    /// contents, and atomically renames it over `path`. Any existing file at `path` remains intact
    /// if serialization or confinement fails.
    #[inline]
    fn strict_save(&self, path: impl AsRef<Path>) -> Result<usize, SerializeError> {
        save_bounded::<Self, Self::MaxLen>(self, path.as_ref())
    }

    /// Atomically serializes `self` to a newly created file at `path` within
    /// [`StrictSerialize::MaxLen`], returning the exact number of bytes written and failing with
    /// [`ErrorKind::AlreadyExists`] if `path` already exists.
    #[inline]
    fn strict_save_new(&self, path: impl AsRef<Path>) -> Result<usize, SerializeError> {
        save_new_bounded::<Self, Self::MaxLen>(self, path.as_ref())
    }

    /// Atomically serializes `self` to `path` within [`StrictSerialize::MaxLen`] and returns the
    /// exact number of bytes written, overwriting an existing file when `overwrite` is `true` or
    /// failing with [`ErrorKind::AlreadyExists`] when `overwrite` is `false`.
    #[inline]
    fn strict_save_to(
        &self,
        path: impl AsRef<Path>,
        overwrite: bool,
    ) -> Result<usize, SerializeError> {
        save_to_bounded::<Self, Self::MaxLen>(self, path.as_ref(), overwrite)
    }

    /// Atomically serializes `self` to a file at `path` (alias for
    /// [`StrictFileSave::strict_save`]).
    #[inline]
    fn strict_serialize_to_file(&self, path: impl AsRef<Path>) -> Result<usize, SerializeError> {
        self.strict_save(path)
    }

    /// Atomically serializes `self` to `path` with explicit `overwrite` control (alias for
    /// [`StrictFileSave::strict_save_to`]).
    #[inline]
    fn strict_serialize_to_path(
        &self,
        path: impl AsRef<Path>,
        overwrite: bool,
    ) -> Result<usize, SerializeError> {
        self.strict_save_to(path, overwrite)
    }
}

impl<T: StrictSerialize + ?Sized> StrictFileSave for T {}

/// Confined file deserialization bounded by [`StrictSerialize::MaxLen`].
///
/// Blanket-implemented for every [`StrictDeserialize`] type so every file load automatically
/// enforces `<Self as StrictSerialize>::MaxLen` and trailing-byte rejection without repeating
/// turbofish parameters at call sites.
pub trait StrictFileLoad: StrictDeserialize {
    /// Deserializes `Self` from the file at `path` within [`StrictSerialize::MaxLen`], rejecting
    /// trailing bytes with [`DeserializeError::DataNotEntirelyConsumed`].
    #[inline]
    fn strict_load(path: impl AsRef<Path>) -> Result<Self, DeserializeError> {
        load_bounded::<Self, Self::MaxLen>(path.as_ref())
    }

    /// Deserializes `Self` from the file at `path` (alias for [`StrictFileLoad::strict_load`]).
    #[inline]
    fn strict_deserialize_from_file(path: impl AsRef<Path>) -> Result<Self, DeserializeError> {
        Self::strict_load(path)
    }
}

impl<T: StrictDeserialize> StrictFileLoad for T {}

/// Declares type-level [`StrictFileHeader`] metadata for self-describing, checksummed strict files.
///
/// Implementing [`StrictFileMeta`] automatically enables [`StrictFramedSave`] (and
/// [`StrictFramedLoad`] when [`StrictDeserialize`] is also implemented), validating
/// [`Self::LIB_NAME`] and [`Self::TYPE_NAME`] at compile time.
pub trait StrictFileMeta: StrictSerialize {
    /// Four-byte file magic prefix (defaults to [`STRICT_FILE_MAGIC`], `"SE\0\0"`).
    const MAGIC: [u8; 4] = STRICT_FILE_MAGIC;
    /// Printable ASCII library name up to 26 bytes (defaults to `""`).
    const LIB_NAME: &'static str = "";
    /// Printable ASCII type name up to 26 bytes (defaults to `""`).
    const TYPE_NAME: &'static str = "";
    /// 32-byte semantic type identifier (`SemId`, defaults to zeros).
    const SEM_ID: Bytes32 = Bytes32::zero();

    /// Returns the compile-time validated [`StrictFileSpec`] for `Self`.
    #[inline]
    fn strict_file_spec() -> StrictFileSpec {
        const {
            StrictFileSpec::named(Self::LIB_NAME, Self::TYPE_NAME)
                .with_magic(Self::MAGIC)
                .with_sem_id(Self::SEM_ID)
        }
    }
}

/// Header-framed atomic file and in-memory serialization bounded by [`StrictSerialize::MaxLen`].
///
/// Blanket-implemented for every [`StrictFileMeta`] type.
pub trait StrictFramedSave: StrictFileMeta {
    /// Atomically serializes `self` with its 128-byte [`StrictFileHeader`] and SHA-256 checksum to
    /// `path`, overwriting any existing file on success.
    #[inline]
    fn strict_save_framed(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<StrictFileHeader, SerializeError> {
        let spec = Self::strict_file_spec();
        save_framed_bounded::<Self, Self::MaxLen>(self, &spec, path.as_ref())
    }

    /// Atomically serializes `self` with its 128-byte [`StrictFileHeader`] and SHA-256 checksum to
    /// a newly created file at `path`, failing with [`ErrorKind::AlreadyExists`] if `path`
    /// already exists.
    #[inline]
    fn strict_save_framed_new(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<StrictFileHeader, SerializeError> {
        let spec = Self::strict_file_spec();
        save_framed_new_bounded::<Self, Self::MaxLen>(self, &spec, path.as_ref())
    }

    /// Atomically serializes `self` with its 128-byte [`StrictFileHeader`] and SHA-256 checksum to
    /// `path`, overwriting when `overwrite` is `true` or failing with
    /// [`ErrorKind::AlreadyExists`] when `overwrite` is `false`.
    #[inline]
    fn strict_save_framed_to(
        &self,
        path: impl AsRef<Path>,
        overwrite: bool,
    ) -> Result<StrictFileHeader, SerializeError> {
        let spec = Self::strict_file_spec();
        save_framed_to_bounded::<Self, Self::MaxLen>(self, &spec, path.as_ref(), overwrite)
    }

    /// Computes the exact framed byte length (`128` + payload length) of `self` within
    /// [`StrictSerialize::MaxLen`] without allocating or touching disk.
    #[inline]
    fn strict_framed_len(&self) -> Result<usize, SerializeError> {
        framed_len_bounded::<Self, Self::MaxLen>(self)
    }

    /// Serializes `self` with its 128-byte [`StrictFileHeader`] and SHA-256 checksum directly into
    /// `buf` without heap allocation, returning the computed header and total bytes written.
    #[inline]
    fn strict_serialize_framed_to_slice(
        &self,
        buf: &mut [u8],
    ) -> Result<(StrictFileHeader, usize), SerializeError> {
        let spec = Self::strict_file_spec();
        serialize_framed_to_slice_bounded::<Self, Self::MaxLen>(self, &spec, buf)
    }

    /// Serializes `self` with its 128-byte [`StrictFileHeader`] and SHA-256 checksum into a newly
    /// allocated `Vec<u8>` bounded by [`StrictSerialize::MaxLen`].
    #[inline]
    fn to_strict_framed_vec(&self) -> Result<(StrictFileHeader, Vec<u8>), SerializeError> {
        let spec = Self::strict_file_spec();
        to_framed_vec_bounded::<Self, Self::MaxLen>(self, &spec)
    }
}

impl<T: StrictFileMeta + ?Sized> StrictFramedSave for T {}

/// Header-framed file, slice, and stream deserialization bounded by [`StrictSerialize::MaxLen`]
/// with metadata and SHA-256 checksum verification.
///
/// Blanket-implemented for every type implementing both [`StrictFileMeta`] and
/// [`StrictDeserialize`].
pub trait StrictFramedLoad: StrictFileMeta + StrictDeserialize {
    /// Deserializes `Self` from the framed file at `path`, verifying [`StrictFileMeta`] header
    /// fields, [`StrictSerialize::MaxLen`], trailing-byte absence, and the SHA-256 checksum.
    #[inline]
    fn strict_load_framed(path: impl AsRef<Path>) -> Result<Self, FramedLoadError> {
        Self::strict_load_framed_with_header(path).map(|(_, val)| val)
    }

    /// Deserializes `Self` alongside its validated [`StrictFileHeader`] from `path`.
    #[inline]
    fn strict_load_framed_with_header(
        path: impl AsRef<Path>,
    ) -> Result<(StrictFileHeader, Self), FramedLoadError> {
        let spec = Self::strict_file_spec();
        load_framed_bounded::<Self, Self::MaxLen>(Some(&spec), path.as_ref())
    }

    /// Deserializes `Self` from an in-memory framed byte slice, verifying [`StrictFileMeta`]
    /// header fields, [`StrictSerialize::MaxLen`], the SHA-256 checksum, and trailing-byte
    /// absence.
    #[inline]
    fn from_strict_framed_slice(data: &[u8]) -> Result<Self, FramedLoadError> {
        Self::from_strict_framed_slice_with_header(data).map(|(_, val)| val)
    }

    /// Deserializes `Self` alongside its validated [`StrictFileHeader`] from an in-memory framed
    /// byte slice.
    #[inline]
    fn from_strict_framed_slice_with_header(
        data: &[u8],
    ) -> Result<(StrictFileHeader, Self), FramedLoadError> {
        let spec = Self::strict_file_spec();
        from_framed_slice_bounded::<Self, Self::MaxLen>(Some(&spec), data)
    }

    /// Deserializes `Self` from a framed [`std::io::Read`] stream, verifying [`StrictFileMeta`]
    /// header fields, [`StrictSerialize::MaxLen`], clean EOF, and the SHA-256 checksum.
    #[inline]
    fn strict_deserialize_framed(read: impl io::Read) -> Result<Self, FramedLoadError> {
        Self::strict_deserialize_framed_with_header(read).map(|(_, val)| val)
    }

    /// Deserializes `Self` alongside its validated [`StrictFileHeader`] from a framed
    /// [`std::io::Read`] stream.
    #[inline]
    fn strict_deserialize_framed_with_header(
        read: impl io::Read,
    ) -> Result<(StrictFileHeader, Self), FramedLoadError> {
        let spec = Self::strict_file_spec();
        load_framed_io::<Self, Self::MaxLen>(Some(&spec), StdIo::new(read))
    }
}

impl<T: StrictFileMeta + StrictDeserialize> StrictFramedLoad for T {}
