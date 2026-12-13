# Changelog

## v0.7.0

- Add `ExtentMapper` (`Extents`, `VolumeFlags`, `Dirty`) on the fs returned by
  `Open`: the on-disk extents of a file's unnamed `$DATA` stream, so a caller
  can patch bytes in place on the raw device. Read-only; the library writes
  nothing. Typed refusals `ErrResident`, `ErrCompressed`, `ErrSparse`,
  `ErrEncrypted`, `ErrUninitialized`, `ErrIncomplete`.
- Add `FuzzExtents` and ntfs-3g interop tests (round-trip patch).
