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

//! Fixed 128-byte [`StrictFileHeader`] and metadata types for framed strict files.

use core::fmt::{self, Display, Formatter};
use std::error::Error;
use std::io;

use amplify::Bytes32;
use strict_encoding::{
    DecodeError, DeserializeError, IoError, MaxLen, ReadRaw, StrictDecode, StrictDeserialize,
    StrictEncode, StrictSerialize, WriteRaw,
};

use crate::sha256::Sha256;

/// Default four-byte magic (`"SE\0\0"`) identifying a framed strict-encoded file.
pub const STRICT_FILE_MAGIC: [u8; 4] = *b"SE\0\0";

/// Fixed serialized byte length of [`StrictFileHeader`] on disk.
pub const STRICT_FILE_HEADER_LEN: usize = 128;

/// Maximum ASCII byte length of `lib_name` and `type_name` slots in [`StrictFileHeader`].
pub const STRICT_FILE_NAME_LEN: usize = 26;

/// Byte offset of the 32-byte `checksum` field inside [`StrictFileHeader`].
pub(crate) const HEADER_CHECKSUM_OFFSET: usize = 96;

/// Identifies which name slot in [`StrictFileHeader`] failed validation.
#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
pub enum HeaderNameField {
    /// The `lib_name` slot (`12..38`).
    LibName,
    /// The `type_name` slot (`38..64`).
    TypeName,
}

impl Display for HeaderNameField {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::LibName => f.write_str("lib_name"),
            Self::TypeName => f.write_str("type_name"),
        }
    }
}

/// Validation error for a 26-byte ASCII name slot in [`StrictFileHeader`] or [`StrictFileSpec`].
#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
pub enum HeaderNameError {
    /// Name exceeds [`STRICT_FILE_NAME_LEN`] (26 bytes).
    TooLong {
        /// Actual byte length of the provided name.
        len: usize,
    },
    /// Name contains a non-printable or non-ASCII byte (outside `0x20..=0x7E`).
    InvalidAsciiByte {
        /// Zero-based byte offset of the offending byte.
        index: usize,
        /// Offending byte value.
        byte: u8,
    },
    /// Fixed 26-byte name slot contains a non-zero byte after its first NUL (`0x00`) terminator.
    TrailingNonZero {
        /// Zero-based byte offset of the unexpected non-zero byte.
        index: usize,
        /// Unexpected non-zero byte value.
        byte: u8,
    },
}

impl Display for HeaderNameError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { len } => write!(
                f,
                "header name length {len} exceeds maximum of {STRICT_FILE_NAME_LEN} bytes"
            ),
            Self::InvalidAsciiByte { index, byte } => {
                write!(
                    f,
                    "invalid ASCII byte 0x{byte:02x} in header name at index {index}"
                )
            }
            Self::TrailingNonZero { index, byte } => write!(
                f,
                "non-zero byte 0x{byte:02x} after NUL padding in header name at index {index}"
            ),
        }
    }
}

impl Error for HeaderNameError {}

/// Expected metadata specification written into or verified against a [`StrictFileHeader`].
#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
pub struct StrictFileSpec {
    /// Four-byte magic prefix (defaults to [`STRICT_FILE_MAGIC`]).
    pub magic: [u8; 4],
    /// Zero-padded ASCII library name (up to 26 bytes).
    pub lib_name: [u8; STRICT_FILE_NAME_LEN],
    /// Zero-padded ASCII type name (up to 26 bytes).
    pub type_name: [u8; STRICT_FILE_NAME_LEN],
    /// Semantic type commitment (`SemId`), or zeros if unspecified.
    pub sem_id: Bytes32,
}

impl Default for StrictFileSpec {
    #[inline]
    fn default() -> Self { Self::untyped() }
}

impl StrictFileSpec {
    /// Constructs a specification with [`STRICT_FILE_MAGIC`], empty names, and zero `sem_id`.
    #[inline]
    pub const fn untyped() -> Self {
        Self {
            magic: STRICT_FILE_MAGIC,
            lib_name: [0u8; STRICT_FILE_NAME_LEN],
            type_name: [0u8; STRICT_FILE_NAME_LEN],
            sem_id: Bytes32::zero(),
        }
    }

    /// Constructs a named specification, panicking (at compile time in `const` context) if
    /// `lib_name` or `type_name` exceeds 26 bytes or contains non-printable ASCII bytes.
    #[inline]
    pub const fn named(lib_name: &str, type_name: &str) -> Self {
        Self {
            magic: STRICT_FILE_MAGIC,
            lib_name: StrictFileHeader::name_bytes(lib_name),
            type_name: StrictFileHeader::name_bytes(type_name),
            sem_id: Bytes32::zero(),
        }
    }

    /// Fallibly constructs a named specification, validating both `lib_name` and `type_name`.
    pub fn try_named(
        lib_name: &str,
        type_name: &str,
    ) -> Result<Self, (HeaderNameField, HeaderNameError)> {
        let lib_name = StrictFileHeader::encode_name(lib_name)
            .map_err(|err| (HeaderNameField::LibName, err))?;
        let type_name = StrictFileHeader::encode_name(type_name)
            .map_err(|err| (HeaderNameField::TypeName, err))?;
        Ok(Self {
            magic: STRICT_FILE_MAGIC,
            lib_name,
            type_name,
            sem_id: Bytes32::zero(),
        })
    }

    /// Overrides the four-byte file `magic`.
    #[inline]
    pub const fn with_magic(mut self, magic: [u8; 4]) -> Self {
        self.magic = magic;
        self
    }

    /// Overrides the 32-byte semantic type identifier (`sem_id`).
    #[inline]
    pub const fn with_sem_id(mut self, sem_id: Bytes32) -> Self {
        self.sem_id = sem_id;
        self
    }

    /// Decodes `lib_name` as an ASCII string slice.
    #[inline]
    pub fn lib_name_str(&self) -> Result<&str, HeaderNameError> {
        StrictFileHeader::decode_name(&self.lib_name)
    }

    /// Decodes `type_name` as an ASCII string slice.
    #[inline]
    pub fn type_name_str(&self) -> Result<&str, HeaderNameError> {
        StrictFileHeader::decode_name(&self.type_name)
    }
}

/// File header for strict-serialized content.
///
/// The header has a fixed wire size of [`STRICT_FILE_HEADER_LEN`] (128 bytes):
/// - `0..4`: `magic` (`"SE\0\0"` by default)
/// - `4..12`: `max_len` (`u64` little-endian confinement bound of the payload)
/// - `12..38`: `lib_name` (26-byte zero-padded ASCII library name)
/// - `38..64`: `type_name` (26-byte zero-padded ASCII type name)
/// - `64..96`: `sem_id` (32-byte semantic type identifier)
/// - `96..128`: `checksum` (SHA-256 digest of header bytes `0..96` followed by the payload bytes)
#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
pub struct StrictFileHeader {
    /// Four-byte magic prefix (defaults to [`STRICT_FILE_MAGIC`], `"SE\0\0"`).
    pub magic: [u8; 4],
    /// Maximum serialized payload byte length (`u64`).
    pub max_len: u64,
    /// Zero-padded ASCII library name (26 bytes).
    pub lib_name: [u8; STRICT_FILE_NAME_LEN],
    /// Zero-padded ASCII type name (26 bytes).
    pub type_name: [u8; STRICT_FILE_NAME_LEN],
    /// Semantic type identifier (`SemId`) committing to the payload schema.
    pub sem_id: Bytes32,
    /// SHA-256 checksum over the 96-byte header metadata prefix (`0..96`) and payload bytes.
    pub checksum: Bytes32,
}

impl StrictFileHeader {
    /// Constructs a [`StrictFileHeader`] for `payload` under `spec` and `max_len`, computing its
    /// SHA-256 `checksum`.
    pub fn new(spec: &StrictFileSpec, max_len: u64, payload: &[u8]) -> Self {
        let mut header = Self {
            magic: spec.magic,
            max_len,
            lib_name: spec.lib_name,
            type_name: spec.type_name,
            sem_id: spec.sem_id,
            checksum: Bytes32::zero(),
        };
        header.checksum = header.compute_checksum(payload);
        header
    }

    /// Encodes a printable ASCII string (up to 26 bytes) into a NUL-padded 26-byte header slot.
    pub const fn encode_name(name: &str) -> Result<[u8; STRICT_FILE_NAME_LEN], HeaderNameError> {
        let bytes = name.as_bytes();
        if bytes.len() > STRICT_FILE_NAME_LEN {
            return Err(HeaderNameError::TooLong { len: bytes.len() });
        }
        let mut out = [0u8; STRICT_FILE_NAME_LEN];
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if b < 0x20 || b > 0x7E {
                return Err(HeaderNameError::InvalidAsciiByte { index: i, byte: b });
            }
            out[i] = b;
            i += 1;
        }
        Ok(out)
    }

    /// Const-friendly wrapper around [`Self::encode_name`] that panics if `name` is longer than
    /// 26 bytes or contains non-printable ASCII characters.
    pub const fn name_bytes(name: &str) -> [u8; STRICT_FILE_NAME_LEN] {
        match Self::encode_name(name) {
            Ok(arr) => arr,
            Err(HeaderNameError::TooLong { .. }) => {
                panic!("StrictFileHeader name exceeds 26 bytes")
            }
            Err(HeaderNameError::InvalidAsciiByte { .. }) => {
                panic!("StrictFileHeader name must contain only printable ASCII (0x20..=0x7E)")
            }
            Err(HeaderNameError::TrailingNonZero { .. }) => unreachable!(),
        }
    }

    /// Decodes a NUL-padded 26-byte header name slot into a validated printable ASCII `&str`.
    pub fn decode_name(raw: &[u8; STRICT_FILE_NAME_LEN]) -> Result<&str, HeaderNameError> {
        let mut end = STRICT_FILE_NAME_LEN;
        let mut i = 0;
        while i < STRICT_FILE_NAME_LEN {
            let b = raw[i];
            if b == 0 {
                end = i;
                break;
            }
            if !(0x20..=0x7E).contains(&b) {
                return Err(HeaderNameError::InvalidAsciiByte { index: i, byte: b });
            }
            i += 1;
        }
        let mut pad = end;
        while pad < STRICT_FILE_NAME_LEN {
            if raw[pad] != 0 {
                return Err(HeaderNameError::TrailingNonZero {
                    index: pad,
                    byte: raw[pad],
                });
            }
            pad += 1;
        }
        core::str::from_utf8(&raw[..end]).map_err(|err| HeaderNameError::InvalidAsciiByte {
            index: err.valid_up_to(),
            byte: raw[err.valid_up_to()],
        })
    }

    /// Decodes `lib_name` as a validated printable ASCII `&str`.
    #[inline]
    pub fn lib_name_str(&self) -> Result<&str, HeaderNameError> {
        Self::decode_name(&self.lib_name)
    }

    /// Decodes `type_name` as a validated printable ASCII `&str`.
    #[inline]
    pub fn type_name_str(&self) -> Result<&str, HeaderNameError> {
        Self::decode_name(&self.type_name)
    }

    /// Validates both `lib_name` and `type_name` slots and returns them as `(&str, &str)`.
    pub fn validate_names(&self) -> Result<(&str, &str), (HeaderNameField, HeaderNameError)> {
        let lib = self
            .lib_name_str()
            .map_err(|err| (HeaderNameField::LibName, err))?;
        let ty = self
            .type_name_str()
            .map_err(|err| (HeaderNameField::TypeName, err))?;
        Ok((lib, ty))
    }

    /// Serializes this header into its fixed 128-byte wire representation.
    pub fn to_bytes(&self) -> [u8; STRICT_FILE_HEADER_LEN] {
        let mut out = [0u8; STRICT_FILE_HEADER_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4..12].copy_from_slice(&self.max_len.to_le_bytes());
        out[12..38].copy_from_slice(&self.lib_name);
        out[38..64].copy_from_slice(&self.type_name);
        out[64..96].copy_from_slice(self.sem_id.as_slice());
        out[96..128].copy_from_slice(self.checksum.as_slice());
        out
    }

    /// Deserializes a header from its fixed 128-byte wire representation.
    pub fn from_bytes(bytes: &[u8; STRICT_FILE_HEADER_LEN]) -> Self {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);

        let mut max_len_le = [0u8; 8];
        max_len_le.copy_from_slice(&bytes[4..12]);
        let max_len = u64::from_le_bytes(max_len_le);

        let mut lib_name = [0u8; STRICT_FILE_NAME_LEN];
        lib_name.copy_from_slice(&bytes[12..38]);

        let mut type_name = [0u8; STRICT_FILE_NAME_LEN];
        type_name.copy_from_slice(&bytes[38..64]);

        let mut sem_id = [0u8; 32];
        sem_id.copy_from_slice(&bytes[64..96]);

        let mut checksum = [0u8; 32];
        checksum.copy_from_slice(&bytes[96..128]);

        Self {
            magic,
            max_len,
            lib_name,
            type_name,
            sem_id: Bytes32::from_array(sem_id),
            checksum: Bytes32::from_array(checksum),
        }
    }

    /// Computes the expected SHA-256 checksum over this header's 96-byte metadata prefix and
    /// `payload`.
    pub fn compute_checksum(&self, payload: &[u8]) -> Bytes32 {
        let raw = self.to_bytes();
        let mut hasher = Sha256::new();
        hasher.update(&raw[..HEADER_CHECKSUM_OFFSET]);
        hasher.update(payload);
        Bytes32::from_array(hasher.finalize())
    }

    /// Returns `true` if `self.checksum` matches [`Self::compute_checksum`] for `payload`.
    #[inline]
    pub fn verify_checksum(&self, payload: &[u8]) -> bool {
        self.checksum == self.compute_checksum(payload)
    }
}

impl StrictEncode for StrictFileHeader {
    fn strict_encode<W: WriteRaw>(&self, writer: W) -> Result<W, IoError> {
        let writer = self.magic.strict_encode(writer)?;
        let writer = self.max_len.strict_encode(writer)?;
        let writer = self.lib_name.strict_encode(writer)?;
        let writer = self.type_name.strict_encode(writer)?;
        let writer = self.sem_id.strict_encode(writer)?;
        self.checksum.strict_encode(writer)
    }
}

impl StrictDecode for StrictFileHeader {
    fn strict_decode(reader: &mut impl ReadRaw) -> Result<Self, DecodeError> {
        Ok(Self {
            magic: <[u8; 4]>::strict_decode(reader)?,
            max_len: u64::strict_decode(reader)?,
            lib_name: <[u8; STRICT_FILE_NAME_LEN]>::strict_decode(reader)?,
            type_name: <[u8; STRICT_FILE_NAME_LEN]>::strict_decode(reader)?,
            sem_id: Bytes32::strict_decode(reader)?,
            checksum: Bytes32::strict_decode(reader)?,
        })
    }
}

impl StrictSerialize for StrictFileHeader {
    type MaxLen = MaxLen<STRICT_FILE_HEADER_LEN>;
}

impl StrictDeserialize for StrictFileHeader {}

/// Errors occurring when inspecting, verifying, or loading a header-framed strict file.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum FramedLoadError {
    /// Underlying I/O, confinement, decoding, or trailing-byte deserialization error.
    Deserialize(DeserializeError),
    /// File magic prefix did not match expected 4-byte magic.
    BadMagic {
        /// Expected 4-byte magic.
        expected: [u8; 4],
        /// Actual 4-byte magic found at the start of the file.
        found: [u8; 4],
    },
    /// Either `lib_name` or `type_name` in the file header contained invalid ASCII or padding.
    InvalidHeaderName {
        /// Header slot that failed validation.
        field: HeaderNameField,
        /// Specific name validation failure.
        error: HeaderNameError,
    },
    /// Header `max_len` exceeds the reader's static confinement limit `MAX`.
    MaxLenExceeded {
        /// `max_len` declared in [`StrictFileHeader`].
        header_max_len: u64,
        /// Static maximum payload byte limit accepted by the caller.
        max_len: usize,
    },
    /// Header `lib_name` did not match the expected [`StrictFileSpec`].
    LibNameMismatch {
        /// Expected 26-byte library name slot.
        expected: [u8; STRICT_FILE_NAME_LEN],
        /// Found 26-byte library name slot.
        found: [u8; STRICT_FILE_NAME_LEN],
    },
    /// Header `type_name` did not match the expected [`StrictFileSpec`].
    TypeNameMismatch {
        /// Expected 26-byte type name slot.
        expected: [u8; STRICT_FILE_NAME_LEN],
        /// Found 26-byte type name slot.
        found: [u8; STRICT_FILE_NAME_LEN],
    },
    /// Header `sem_id` did not match the expected [`StrictFileSpec`].
    SemIdMismatch {
        /// Expected semantic type identifier.
        expected: Bytes32,
        /// Found semantic type identifier.
        found: Bytes32,
    },
    /// SHA-256 digest over header metadata and payload did not match `header.checksum`.
    ChecksumMismatch {
        /// Checksum recorded in the file header.
        expected: Bytes32,
        /// Actual checksum computed from the file contents.
        found: Bytes32,
    },
}

impl Display for FramedLoadError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deserialize(err) => Display::fmt(err, f),
            Self::BadMagic { expected, found } => {
                write!(
                    f,
                    "invalid strict file magic {found:?} (expected {expected:?})"
                )
            }
            Self::InvalidHeaderName { field, error } => {
                write!(f, "invalid {field} in strict file header: {error}")
            }
            Self::MaxLenExceeded {
                header_max_len,
                max_len,
            } => write!(
                f,
                "strict file header max_len ({header_max_len}) exceeds reader limit ({max_len})"
            ),
            Self::LibNameMismatch { expected, found } => {
                let exp = StrictFileHeader::decode_name(expected).unwrap_or("<invalid>");
                let got = StrictFileHeader::decode_name(found).unwrap_or("<invalid>");
                write!(
                    f,
                    "strict file library mismatch: expected {exp:?}, found {got:?}"
                )
            }
            Self::TypeNameMismatch { expected, found } => {
                let exp = StrictFileHeader::decode_name(expected).unwrap_or("<invalid>");
                let got = StrictFileHeader::decode_name(found).unwrap_or("<invalid>");
                write!(
                    f,
                    "strict file type mismatch: expected {exp:?}, found {got:?}"
                )
            }
            Self::SemIdMismatch { expected, found } => {
                write!(
                    f,
                    "strict file SemId mismatch: expected {expected:x}, found {found:x}"
                )
            }
            Self::ChecksumMismatch { expected, found } => write!(
                f,
                "strict file SHA-256 checksum mismatch: expected {expected:x}, found {found:x}"
            ),
        }
    }
}

impl Error for FramedLoadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Deserialize(err) => Some(err),
            Self::InvalidHeaderName { error, .. } => Some(error),
            _ => None,
        }
    }
}

impl From<DeserializeError> for FramedLoadError {
    #[inline]
    fn from(err: DeserializeError) -> Self { Self::Deserialize(err) }
}

impl From<DecodeError> for FramedLoadError {
    #[inline]
    fn from(err: DecodeError) -> Self { Self::Deserialize(err.into()) }
}

impl From<IoError> for FramedLoadError {
    #[inline]
    fn from(err: IoError) -> Self { Self::Deserialize(DecodeError::from(err).into()) }
}

impl From<io::Error> for FramedLoadError {
    #[inline]
    fn from(err: io::Error) -> Self { Self::Deserialize(DecodeError::from(err).into()) }
}
