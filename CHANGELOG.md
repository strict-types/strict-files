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
  `strict_save_framed_to`, `strict_load_framed`, `strict_load_framed_any`, `strict_inspect_file`,
  and `strict_verify_file`) with magic, `max_len`, library/type names, `SemId`, and full-file
  SHA-256 checksum verification (`cypherhash`) based on `strict_encoding` PR #50.
