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
//! `strict_files` provides atomic file saving and bounded file loading built on top of
//! [`strict_encoding`]:
//!
//! - [`StrictFileSave`] and [`StrictFileLoad`]: extension traits automatically implemented for all
//!   types implementing [`StrictSerialize`] and [`StrictDeserialize`], enforcing the type's
//!   [`StrictSerialize::MaxLen`] bound on every file save and load without repeating or mismatching
//!   size limits at call sites.
//! - [`strict_save`], [`strict_save_new`], and [`strict_load`]: standalone functions accepting an
//!   explicit `const MAX: usize` bound for ad-hoc or foreign types implementing [`StrictEncode`] /
//!   [`StrictDecode`].
//!
//! # Example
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

pub extern crate strict_encoding;

use core::sync::atomic::{AtomicU64, Ordering};
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

#[cfg(feature = "derive")]
#[cfg_attr(docsrs, doc(cfg(feature = "derive")))]
pub use strict_encoding::derive;
pub use strict_encoding::{
    DecodeError, DeserializeError, IoError, MaxLen, SerializeError, SerializedBytes, StrictDecode,
    StrictDeserialize, StrictEncode, StrictMaxLen, StrictSerialize,
};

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

fn write_temp_sibling<T, M>(
    value: &T,
    path: &Path,
) -> Result<(PathBuf, TempFileGuard), SerializeError>
where
    T: StrictEncode + ?Sized,
    M: StrictMaxLen,
{
    let (parent, stem) = prepare_target_path(path)?;
    let pid = std::process::id();

    let (tmp_path, file) = loop {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{stem}.strict-tmp.{pid}.{seq}"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => break (candidate, f),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    };

    let guard = TempFileGuard::armed(tmp_path.clone());
    let mut writer = io::BufWriter::new(file);
    M::serialize_stream(value, &mut writer)?;
    writer.flush()?;
    let file = writer.into_inner().map_err(|e| e.into_error())?;
    file.sync_all()?;
    drop(file);

    Ok((tmp_path, guard))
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

fn save_bounded<T, M>(value: &T, path: &Path) -> Result<(), SerializeError>
where
    T: StrictEncode + ?Sized,
    M: StrictMaxLen,
{
    let (tmp_path, mut guard) = write_temp_sibling::<T, M>(value, path)?;
    fs::rename(&tmp_path, path)?;
    guard.disarm();
    Ok(())
}

fn save_new_bounded<T, M>(value: &T, path: &Path) -> Result<(), SerializeError>
where
    T: StrictEncode + ?Sized,
    M: StrictMaxLen,
{
    if fs::symlink_metadata(path).is_ok() {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
    }
    let (tmp_path, _guard) = write_temp_sibling::<T, M>(value, path)?;
    match fs::hard_link(&tmp_path, path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::Unsupported => {
            copy_temp_to_new(&tmp_path, path)?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

fn load_bounded<T, M>(path: &Path) -> Result<T, DeserializeError>
where
    T: StrictDecode,
    M: StrictMaxLen,
{
    let file = fs::File::open(path)?;
    let reader = io::BufReader::new(file);
    M::deserialize_stream(reader)
}

/// Atomically encodes `value` to a file at `path`, enforcing a `MAX`-byte limit.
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
) -> Result<(), SerializeError>
where
    T: StrictEncode + ?Sized,
{
    save_bounded::<T, MaxLen<MAX>>(value, path.as_ref())
}

/// Atomically encodes `value` to a newly created file at `path`, enforcing a `MAX`-byte limit and
/// failing with [`std::io::ErrorKind::AlreadyExists`] if `path` already exists.
///
/// Encodes and `sync_all`s a sibling temporary file before linking it at `path`, ensuring
/// concurrent readers never observe partial data and failed encodings never leave an empty or
/// truncated file at `path`.
pub fn strict_save_new<T, const MAX: usize>(
    value: &T,
    path: impl AsRef<Path>,
) -> Result<(), SerializeError>
where
    T: StrictEncode + ?Sized,
{
    save_new_bounded::<T, MaxLen<MAX>>(value, path.as_ref())
}

/// Decodes `T` from the file at `path` within `MAX` bytes, verifying the file reaches EOF
/// immediately after the decoded value.
///
/// Returns [`DeserializeError::DataNotEntirelyConsumed`] if trailing bytes remain in the file.
pub fn strict_load<T, const MAX: usize>(path: impl AsRef<Path>) -> Result<T, DeserializeError>
where T: StrictDecode {
    load_bounded::<T, MaxLen<MAX>>(path.as_ref())
}

/// Confined atomic file serialization bounded by [`StrictSerialize::MaxLen`].
///
/// Blanket-implemented for every [`StrictSerialize`] type so every file save automatically enforces
/// `<Self as StrictSerialize>::MaxLen` without repeating turbofish parameters at call sites.
pub trait StrictFileSave: StrictSerialize {
    /// Atomically serializes `self` to a file at `path`, enforcing [`StrictSerialize::MaxLen`].
    ///
    /// Writes to a sibling temporary file in the target directory, flushes and `sync_all`s the
    /// contents, and atomically renames it over `path`. Any existing file at `path` remains intact
    /// if serialization or confinement fails.
    #[inline]
    fn strict_save(&self, path: impl AsRef<Path>) -> Result<(), SerializeError> {
        save_bounded::<Self, Self::MaxLen>(self, path.as_ref())
    }

    /// Atomically serializes `self` to a newly created file at `path` within
    /// [`StrictSerialize::MaxLen`], failing with [`std::io::ErrorKind::AlreadyExists`] if `path`
    /// already exists.
    #[inline]
    fn strict_save_new(&self, path: impl AsRef<Path>) -> Result<(), SerializeError> {
        save_new_bounded::<Self, Self::MaxLen>(self, path.as_ref())
    }

    /// Atomically serializes `self` to a file at `path` (alias for
    /// [`StrictFileSave::strict_save`]).
    #[inline]
    fn strict_serialize_to_file(&self, path: impl AsRef<Path>) -> Result<(), SerializeError> {
        self.strict_save(path)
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
