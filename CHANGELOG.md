Change Log
==========

## v0.1.0

### Added

- Extract confined atomic file persistence (`StrictFileSave`, `StrictFileLoad`, `strict_save`,
  `strict_save_new`, `strict_load`) from `strict_encoding` into standalone `strict_files` crate,
  enforcing trait-level `StrictSerialize::MaxLen` bounds.
