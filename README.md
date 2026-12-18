# Strict files

![Build](https://github.com/strict-types/strict-files/workflows/Build/badge.svg)
![Tests](https://github.com/strict-types/strict-files/workflows/Tests/badge.svg)
![Lints](https://github.com/strict-types/strict-files/workflows/Lints/badge.svg)
[![codecov](https://codecov.io/gh/strict-types/strict-files/branch/master/graph/badge.svg)](https://codecov.io/gh/strict-types/strict-files)

[![crates.io](https://img.shields.io/crates/v/strict_files)](https://crates.io/crates/strict_files)
[![Docs](https://docs.rs/strict_files/badge.svg)](https://docs.rs/strict_files)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](https://github.com/rust-secure-code/safety-dance/)
[![Apache-2 licensed](https://img.shields.io/crates/l/strict_files)](./LICENSE)

Deterministic and confined atomic file persistence for [strict-encoded](https://github.com/strict-types/strict-encoding)
data structures and [strict types](https://strict-types.org).

This crate forbids `unsafe` code and enforces static maximum byte-size confinement
(`StrictSerialize::MaxLen`) at the trait level, atomic write-sync-rename durability, strict
trailing-byte rejection when reading persisted files, and optional 128-byte self-describing
checksummed headers (`StrictFileHeader`).

The development of the library is performed by [UBIDECO Labs](https://ubideco.org),
a part of [InDCS](https://indcs.org).

## Documentation

Detailed developer & API documentation for the library can be accessed at
<https://docs.rs/strict_files/>

## Usage

Add `strict_files` to the `[dependencies]` section of your `Cargo.toml`:

```toml
strict_files = "0.1"
```

`StrictFileSave` and `StrictFileLoad` are automatically implemented for all types implementing
`StrictSerialize` and `StrictDeserialize`, enforcing `<Self as StrictSerialize>::MaxLen` so call
sites never repeat or mismatch maximum file size bounds:

```rust
use strict_encoding::{StrictDecode, StrictDeserialize, StrictEncode, StrictSerialize};
use strict_files::{StrictFileLoad, StrictFileSave};

#[derive(Clone, PartialEq, Eq, Debug)]
#[derive(StrictEncode, StrictDecode, StrictSerialize, StrictDeserialize)]
#[strict_type(max_len = 4096)]
struct StateSnapshot {
    epoch: u64,
    checksum: [u8; 32],
}
```

- `StrictFileSave::strict_save` (and alias `strict_serialize_to_file`) writes to a sibling temporary
  file in the target directory, flushes and `sync_all`s the contents, atomically renames it over
  the destination path, and returns the exact serialized byte count (`usize`). Any existing file
  remains untouched if serialization or `MaxLen` confinement fails.
- `StrictFileSave::strict_save_new` atomically persists to a brand-new path and returns the exact
  serialized byte count, failing with `ErrorKind::AlreadyExists` instead of overwriting an existing
  file.
- `StrictFileSave::strict_save_to` (and alias `strict_serialize_to_path`) accepts an explicit
  `overwrite: bool` flag, dispatching atomically between `strict_save` and `strict_save_new`.
- `StrictFileLoad::strict_load` (and alias `strict_deserialize_from_file`) deserializes within
  `StrictSerialize::MaxLen` bytes and rejects trailing unconsumed bytes with
  `DeserializeError::DataNotEntirelyConsumed`.
- Standalone `strict_save`, `strict_save_new`, `strict_save_to`, and `strict_load` functions accept
  an explicit `const MAX: usize` bound for ad-hoc or foreign `StrictEncode` / `StrictDecode` types.

### Framed self-describing files (`StrictFileHeader`)

For persisted files that need magic-byte detection, type/schema identification, and on-disk
bit-rot protection, implement `StrictFileMeta` (or pass a `StrictFileSpec` to standalone functions)
to prepend a fixed 128-byte `StrictFileHeader` (`"SE\0\0"` magic, `max_len`, 26-byte `lib_name` and
`type_name`, 32-byte `SemId`, and full-file SHA-256 `checksum`):

```rust
use strict_encoding::{StrictDecode, StrictDeserialize, StrictEncode, StrictSerialize};
use strict_files::{
    Bytes32, StrictFileMeta, StrictFramedLoad, StrictFramedSave, strict_inspect_file,
    strict_verify_file,
};

#[derive(Clone, PartialEq, Eq, Debug)]
#[derive(StrictEncode, StrictDecode, StrictSerialize, StrictDeserialize)]
#[strict_type(max_len = 4096)]
struct StateSnapshot {
    epoch: u64,
    checksum: [u8; 32],
}

impl StrictFileMeta for StateSnapshot {
    const LIB_NAME: &'static str = "Consensus";
    const TYPE_NAME: &'static str = "StateSnapshot";
    const SEM_ID: Bytes32 = Bytes32::zero();
}
```

- `StrictFramedSave::strict_save_framed`, `strict_save_framed_new`, and `strict_save_framed_to`
  atomically stream the 128-byte header and payload while computing the full-file SHA-256 digest;
  `strict_framed_len`, `strict_serialize_framed_to_slice`, and `to_strict_framed_vec` provide
  zero-allocation slice and exact-capacity in-memory framing.
- `StrictFramedLoad::strict_load_framed` (and `strict_load_framed_with_header`),
  `from_strict_framed_slice` (and `from_strict_framed_slice_with_header`), and
  `strict_deserialize_framed` (and `strict_deserialize_framed_with_header`) verify magic,
  library/type names, `SemId`, `max_len`, trailing-byte absence, and the SHA-256 checksum across
  files, byte slices, and `std::io::Read` streams.
- `strict_inspect_file` / `strict_inspect_framed` and `strict_verify_file` / `strict_verify_framed`
  inspect header metadata and verify SHA-256 integrity without needing the concrete Rust payload
  type.

### Feature flags

- `derive`: enables `strict_encoding/derive` and re-exports `strict_encoding::derive`.
- `heapless`: enables `strict_encoding/heapless` and `amplify/heapless` (and re-exports `heapless`)
  for persisting `Confined` fixed-capacity `heapless` collections.
- `all`: enables `derive` and `heapless`.

## Contributing

Contribution guidelines can be found in [CONTRIBUTING](./CONTRIBUTING.md).

## Licensing

The library is distributed on the terms of the Apache 2.0 open-source license.
See [LICENSE](./LICENSE) for details.
