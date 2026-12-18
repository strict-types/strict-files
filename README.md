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
(`StrictSerialize::MaxLen`) at the trait level, atomic write-sync-rename durability, and strict
trailing-byte rejection when reading persisted files.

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
  file in the target directory, flushes and `sync_all`s the contents, and atomically renames it over
  the destination path. Any existing file remains untouched if serialization or `MaxLen` confinement
  fails.
- `StrictFileSave::strict_save_new` atomically persists to a brand-new path, failing with
  `ErrorKind::AlreadyExists` instead of overwriting an existing file.
- `StrictFileLoad::strict_load` (and alias `strict_deserialize_from_file`) deserializes within
  `StrictSerialize::MaxLen` bytes and rejects trailing unconsumed bytes with
  `DeserializeError::DataNotEntirelyConsumed`.
- Standalone `strict_save`, `strict_save_new`, and `strict_load` functions accept an explicit
  `const MAX: usize` bound for ad-hoc or foreign `StrictEncode` / `StrictDecode` types.

### Feature flags

- `derive`: enables `strict_encoding/derive` and re-exports `strict_encoding::derive`.
- `all`: enables `derive`.

## Contributing

Contribution guidelines can be found in [CONTRIBUTING](./CONTRIBUTING.md).

## Licensing

The library is distributed on the terms of the Apache 2.0 open-source license.
See [LICENSE](./LICENSE) for details.
