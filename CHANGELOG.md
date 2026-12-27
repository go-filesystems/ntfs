# Changelog

## v0.8.0

- Fix: `ReadFile` and `OpenFile` returned the stale contents of the clusters
  past a stream's initialized size. Those bytes now read as zeros, as ntfs-3g
  reads them, in plain and LZNT1-compressed streams; index blocks past the
  initialized size of `$INDEX_ALLOCATION` are no longer walked.
- Add `InitializedExtentMapper` (`InitializedExtents`) on the fs returned by
  `Open`: the extents of a file whose initialized size is below its data size,
  and that initialized size. `Extents` still refuses such a file with
  `ErrUninitialized`.

## v0.7.2

- Extension records reached through `$ATTRIBUTE_LIST` must be in use, carry the
  sequence the list recorded, and name their base record by number and
  sequence; the list's entries for the base record must match its sequence.
  A mismatch gives `ErrStaleReference` (so `Extents` returns no extents; reads
  of such a file fail too).

## v0.7.1

- `Extents` compares each directory entry's MFT sequence number with its
  record's and refuses a mismatch (a reused record) with the new
  `ErrStaleReference`, returning no extents.
- `Extents` also requires the entry's record to carry a `$FILE_NAME` naming the
  directory just walked (record and sequence) and the entry's name, else
  `ErrStaleReference`: refuses stale entries in freed index blocks, cross-linked
  entries and user entries naming metadata records such as `$UsnJrnl`.
- `Extents` refuses every path below `/$Extend` with `ErrSystemFile`.

## v0.7.0

- Add `ExtentMapper` (`Extents`, `VolumeFlags`, `Dirty`) on the fs returned by
  `Open`: the on-disk extents of a file's unnamed `$DATA` stream, so a caller
  can patch bytes in place on the raw device. Read-only; the library writes
  nothing. Typed refusals `ErrResident`, `ErrCompressed`, `ErrSparse`,
  `ErrEncrypted`, `ErrUninitialized`, `ErrIncomplete`, `ErrSystemFile` (MFT
  records below 16). Runs past the volume's total-sector count are refused,
  and so is a boot sector whose count is zero or absurd. An `$ATTRIBUTE_LIST`
  extension record that does not name the listing record as its base is
  refused (a forged list can no longer splice another file's runs in).
- Add `FuzzExtents` and ntfs-3g interop tests (round-trip patch).
