<p align="center"><img src="https://raw.githubusercontent.com/go-filesystems/brand/main/social/go-filesystems-ntfs.png" alt="go-filesystems/ntfs" width="720"></p>

# ntfs package

[![Go Reference](https://pkg.go.dev/badge/github.com/go-filesystems/ntfs.svg)](https://pkg.go.dev/github.com/go-filesystems/ntfs)
[![License: BSD-3-Clause](https://img.shields.io/badge/License-BSD%203--Clause-blue.svg)](https://opensource.org/licenses/BSD-3-Clause)
[![CI](https://github.com/go-filesystems/ntfs/actions/workflows/ci.yml/badge.svg)](https://github.com/go-filesystems/ntfs/actions/workflows/ci.yml)

This package provides a minimal NTFS driver that implements the
`filesystem.Filesystem` interface.

Implementation details:

- The driver stores a small header region at the start of the image and
	places file blobs after that header. All operations (read/write/mkdir/rename)
	operate inside the image file rather than on the host filesystem.
- This is a lightweight, test-oriented implementation and does not attempt to
	implement the full NTFS on-disk format. Use a real NTFS implementation for
	full compatibility or integration tests.

**`Format` does not create NTFS.** It writes the private `NTFSIMG1` mock, which
no other tool (Windows, ntfs-3g, `ntfsfix`) can mount. Use `mkntfs` for a real
volume; `Open` then reads it read-only.

`Open` sniffs the boot sector: genuine NTFS volumes are handed to a read-only
on-disk reader (`real_ntfs.go` / `real_ntfs_features.go`) that parses real
structures straight off disk; the custom `NTFSIMG1` blob format keeps using the
legacy read/write code path.

## Support summary — NTFSIMG1 (in-image mock, read/write)

| Feature | Status | Notes |
|---|---:|---|
| Open / Close | ✅ | Minimal in-image implementation |
| ReadFile / WriteFile | ✅ | Blob storage model inside image |
| OpenFile (`filesystem.Opener`), both readers | ✅ | Positional reads. This package's own format: one contiguous extent. A real NTFS volume: a resident stream from memory, a plain non-resident one by range over its runlist (holes as zeros, each touched run checked to lie inside the image); a compressed (LZNT1) one is read unit by unit (at most 64 KiB each), only the units the window touches, so a read allocates by its window and never by the declared size; an encrypted one is refused. A 1 MiB read at 66 MiB of a 72 MiB file allocates nothing through it and 75.5 MB through `ReadFile` |
| MkDir / Delete / Rename | ✅ | Implemented (recursive delete supported) |
| Symlink (create) | ✅ | NTFSIMG1 in-image driver |
| ReadLink (read target) | ✅ | NTFSIMG1 metadata |
| Free-list reuse | ✅ | In-image free-list and reuse implemented |
| Volume label | ✅ | `Label` / `SetLabel` (filesystem.Labeller) |
| Grow / Shrink / Resize | ✅ | `FS.Grow` / `FS.Shrink` / `FS.Resize` resize the NTFSIMG1 image in place; NOT real on-disk NTFS resize (real reader returns an error) |
| Compaction | ✅ | `FS.Compact` relocates blobs to remove fragmentation and rebuilds the free-list; `FS.FragmentationStats` / `FS.Layout` report usage and layout |

## Support summary — real on-disk NTFS (read-only)

| Feature | Status | Notes |
|---|---:|---|
| Boot sector / $MFT / FILE records | ✅ | USA fixup, attribute walk, fragmented $MFT runlist |
| Resident / non-resident $DATA | ✅ | Data-run (runlist) decoding |
| Directory listing | ✅ | `$INDEX_ROOT` + `$INDEX_ALLOCATION` (INDX) |
| LZNT1 compression | ✅ | Per-compression-unit decode; validated byte-exact vs ntfs-3g |
| Sparse files | ✅ | Sparse runs read back as zeroes |
| Named data streams (ADS) | ✅ | `StreamReader`: `ListStreams` / `ReadStream` |
| Symlinks / junctions | ✅ | `$REPARSE_POINT` (`IO_REPARSE_TAG_SYMLINK` / `IO_REPARSE_TAG_MOUNT_POINT`) and ntfs-3g `IntxLNK`; `ReadLink`. `Stat` reports mode `0o120777` and `ListDir` type 7 for the reparse kinds (not yet for `IntxLNK`) |
| `$ATTRIBUTE_LIST` (spanning records) | ✅ | Extension records stitched; split runlists merged by VCN |
| Volume label | ✅ | `Label` reads `$VOLUME_NAME` |
| Timestamps | ✅ | `filesystem.TimesReader`: creation, modification, MFT-change and access as 100 ns FILETIMEs (UTC) from `$STANDARD_INFORMATION`, `$FILE_NAME` only as fallback; 0 / out-of-range stays unrecorded. Not on the NTFSIMG1 mock |
| Case-insensitive lookup | ✅ | Names compare through the volume's `$UpCase` (MFT record 10, exactly 128 KiB, else Unicode upper-casing); an exact match wins |
| Dirty volume | ✅ | `ntfs.DirtyReporter.VolumeDirty()` reads `VOLUME_IS_DIRTY`; `$LogFile` is never replayed, so a dirty volume may read stale |
| Write path | ⚠️ No | Read-only reader; every mutator returns a `*ntfs.ReadOnlyError` (`errors.Is(err, ntfs.ErrReadOnlyVolume)`) |
| EFS-encrypted data | ⚠️ No | Not decodable without the user's keys (clear error) |

Named streams are read through the package's `StreamReader` capability:

```go
if sr, ok := fs.(ntfs.StreamReader); ok {
	names, _ := sr.ListStreams("/notes.txt")     // e.g. ["", "author"]
	author, _ := sr.ReadStream("/notes.txt", "author")
	_ = author
}
```

Notes on current capabilities:

- Path normalization: paths are normalized and stored with a leading `/`.
- Parent directories: `WriteFile` will create any missing parent directories.
- Directory rename: renaming a directory updates all nested entries.
- Deletion: `DeleteDir` removes a directory and its contents recursively.

## Extents (in-place patch support)

The reader never writes. To let a caller overwrite bytes of an existing file
in place on the raw block device (file size and allocation unchanged), the fs
returned by `Open` also implements `ntfs.ExtentMapper`:

```go
m := fsys.(ntfs.ExtentMapper)
if dirty, err := m.Dirty(); err != nil || dirty { /* refuse: volume not clean */ }
exts, err := m.Extents(`/Windows/System32/config/SYSTEM`)
// each Extent{FileOffset, DiskOffset, Length int64}: file bytes
// [FileOffset, FileOffset+Length) live at device offset DiskOffset.
```

Extents cover `[0, file size)` exactly (clipped to the data size, not the
allocated size). Physically adjacent runs are coalesced. Typed refusals, all
testable with `errors.Is`: `ErrResident` (data lives in the MFT record),
`ErrCompressed`, `ErrSparse` (a hole in range), `ErrEncrypted`,
`ErrUninitialized` (initialized size below data size), `ErrIncomplete`
(attribute-list span not resolvable); more than 2^20 extents wraps
`ErrTooLarge`. The NTFS metadata files (MFT records below 16: `$MFT`,
`$LogFile`, `$Bitmap`, ...) and every path below `/$Extend` are refused with
`ErrSystemFile`. A directory entry whose sequence number differs from its
MFT record's (a reused record) is refused with `ErrStaleReference`, for every
component of the path, and so is an entry its record does not confirm: the
record's `$FILE_NAME` must name the directory just walked (record and sequence)
and the entry's name, which also refuses entries left in freed index blocks (the
index `$BITMAP` is not read) and metadata records named from a user directory.
The refusal may also hide a live entry of the same name: it fails closed.
An extension record reached through `$ATTRIBUTE_LIST` that is freed, reused, or
does not name its base record (number and sequence) is refused the same way. A run that
ends past the volume's total-sector count (boot sector 0x28; a zero or absurd
count refuses every mapping) is refused, so an
extent never points outside the volume. `$Bitmap` is not cross-checked for
clusters shared with another file. `VolumeFlags()` and `Dirty()` expose `$VOLUME_INFORMATION`
(`VolumeFlagDirty`, ...). Caveats: check `Dirty()` first; hibernation and Fast
Startup state are not checked; overwriting through the device bypasses any
journal, so the volume must be offline. Tests compare against ntfs-3g
(`FuzzExtents` covers hostile images).

A file may be longer than what was ever written to it: NTFS records an
*initialized size*, and every byte past it reads as zero whatever its clusters
hold. Registry hives are often in that state. `ReadFile` and `OpenFile` return
those zeros. `Extents` refuses such a file; `InitializedExtents`
(`ntfs.InitializedExtentMapper`) maps it, with every other refusal unchanged,
and says where the zeros start:

```go
exts, initialized, err := fsys.(ntfs.InitializedExtentMapper).InitializedExtents(path)
// [0, initialized) is on the device as mapped; [initialized, size) is zeros:
// do not read it from the device, and do not write there.
```

## Untrusted input

An image is attacker-controlled data. Every allocation a value in the image can
size is bounded before it happens, and a hostile image gets an error, not an
out-of-memory kill:

- a data run must lie inside the image (the last byte of every allocated span
  is read before the buffer is made), and metadata attributes
  (`$INDEX_ALLOCATION`, `$ATTRIBUTE_LIST`, `$REPARSE_POINT`) may not be sparse;
- a compressed stream is sized by its runlist, not by the `realSize` claim, and
  a compression unit is at most 64 KiB (Linux ntfs3: 16 clusters of at most
  4096 bytes);
- index entries must be at least 0x10 bytes with the key inside the entry
  (Linux ntfs3 `hdr_find_e`), so overlapping keys cannot multiply the output;
- `ReadLink` does not read a file larger than a path to look for the
  `IntxLNK` marker;
- sparse `$DATA` legitimately reads back bigger than the image, so it has a
  ceiling: `DefaultMaxDataSize` (1 GiB), lowered with `SetMaxDataSize` on the
  `DataLimiter` that `Open` returns. A read over it fails with an error that
  wraps `ntfs.ErrTooLarge` before anything is allocated.

```go
if l, ok := fsys.(ntfs.DataLimiter); ok {
    l.SetMaxDataSize(64 << 20)
}
```

`FuzzRealNTFS` and `FuzzOpen` drive the read surface; the regression tests are
in `bombs_test.go`.

## Limitations

- The NTFSIMG1 in-image driver does not implement NTFS metadata (ACLs,
	journaling, or real on-disk structures); the real on-disk reader above is
	read-only and does not decode EFS-encrypted data.
- `Grow`/`Shrink`/`Resize` and `Compact` operate on the NTFSIMG1 image format
	only; the real on-disk NTFS reader is read-only and returns an error for
	all of them (resizing a real NTFS volume would require manipulating the
	MFT, `$Bitmap`, and runlists — a separate, much larger project).

## Free-list, reuse, and compaction

- The driver maintains an in-image free-list of blob extents freed by delete
	operations and reuses those extents for subsequent writes when a
	suitably-sized extent is available. Contiguous free extents are coalesced
	to reduce fragmentation.
- `FS.Compact()` relocates blobs to remove fragmentation and rebuilds the
	free-list as a single tail extent; `FS.FragmentationStats()` reports file
	count, bytes used, free-extent count, total free bytes, and largest free
	extent; `FS.Layout()` returns the current per-file blob layout.

## Future improvements

- Real NTFS writes (one tracked issue per write group), a real `mkntfs`
	equivalent, security descriptors (`$Secure`), WOF-compressed data, `$LogFile`
	replay. Timestamps are already read (`TimesReader`).

## Implements

This package implements the `filesystem.Filesystem` interface from the
`github.com/go-filesystems/interface` module. Tools that accept the
`filesystem.Filesystem` abstraction can operate on NTFS images created or
opened by this package.

Example:

```go
import (
	filesystem "github.com/go-filesystems/interface"
	fsnt "github.com/go-filesystems/ntfs"
)

f, _ := fsnt.Open("ntfs.img", -1)
defer f.Close()
var fs filesystem.Filesystem = f
_, _ = fs.Stat("/")
```
