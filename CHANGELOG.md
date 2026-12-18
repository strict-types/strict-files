Change Log
==========

## v0.1.0

### Added

- Extract confined atomic file persistence (`StrictFileSave`, `StrictFileLoad`, `strict_save`,
  `strict_save_new`, `strict_load`) from `strict_encoding` into standalone `strict_files` crate,
  enforcing trait-level `StrictSerialize::MaxLen` bounds.
- Add explicit overwrite-mode atomic persistence (`StrictFileSave::strict_save_to`,
  `StrictFileSave::strict_serialize_to_path`, and `strict_save_to`) from `strict_encoding` PR #54.
- Add 128-byte `StrictFileHeader` framed persistence (`StrictFileSpec`, `StrictFileMeta`,
  `StrictFramedSave`, `StrictFramedLoad`, `strict_save_framed`, `strict_save_framed_new`,
  `strict_save_framed_to`, `strict_framed_len`, `strict_serialize_framed_to_slice`,
  `strict_to_framed_vec`, `strict_load_framed`, `strict_load_framed_any`,
  `strict_from_framed_slice`, `strict_from_framed_slice_any`, `strict_deserialize_framed`,
  `strict_deserialize_framed_any`, `strict_inspect_file`, `strict_inspect_framed`,
  `strict_verify_file`, and `strict_verify_framed`) with magic, `max_len`, library/type names,
  `SemId`, and full-frame SHA-256 checksum verification (`cypherhash`) based on `strict_encoding`
  PR #50.
- Return exact serialized byte counts (`usize`) from `StrictFileSave` and `strict_save*` functions,
  use direct `amplify_io` / `ConfinedIoError` streaming and stack-array header codecs, forward the
  `heapless` feature flag, and add `cargo-fuzz` targets for header and framed codecs.
