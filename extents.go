package filesystem_ntfs

// extents.go — READ-SIDE map of where a file's unnamed $DATA lives on the
// device, so a caller can overwrite bytes of an existing file IN PLACE on the
// raw block device while this library writes nothing. This is not write
// support (issue #42): nothing is allocated, no bitmap or MFT record changes.
//
// The contract is deliberately narrow, because an in-place overwrite from
// outside the driver is only safe when the bytes are plain clusters:
//
//   - a resident $DATA lives in the MFT record, whose sectors carry the update
//     sequence array (fixups): refused with ErrResident;
//   - compressed (LZNT1) and encrypted streams are not byte-addressable:
//     ErrCompressed, ErrEncrypted;
//   - a sparse hole inside [0, size) has no cluster to write to: ErrSparse;
//   - an initialized size below the data size means the tail reads as zeros
//     whatever the clusters hold: ErrUninitialized (InitializedExtents maps
//     such a file and says where the zeros start);
//   - a runlist that does not cover the size, or whose $ATTRIBUTE_LIST
//     fragments leave a gap in the VCNs: ErrIncomplete.
//
// Reference: https://flatcap.github.io/linux-ntfs/ntfs/ (attribute $DATA, data
// runs, attribute flags, $VOLUME_INFORMATION).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// Typed refusals of Extents; test them with errors.Is.
var (
	// ErrResident: the stream is stored in the MFT record itself.
	ErrResident = errors.New("ntfs: $DATA is resident in its MFT record (update-sequence fixups apply); not writable in place")
	// ErrCompressed: the stream is LZNT1-compressed.
	ErrCompressed = errors.New("ntfs: $DATA is compressed")
	// ErrSparse: a hole lies inside the data size.
	ErrSparse = errors.New("ntfs: $DATA has a sparse hole inside its size")
	// ErrEncrypted: the stream is EFS-encrypted.
	ErrEncrypted = errors.New("ntfs: $DATA is encrypted")
	// ErrUninitialized: the initialized size is below the data size.
	ErrUninitialized = errors.New("ntfs: $DATA initialized size is below its data size")
	// ErrIncomplete: the runlist (possibly split over an $ATTRIBUTE_LIST) does
	// not cover the data size, or its fragments are not contiguous in VCN.
	ErrIncomplete = errors.New("ntfs: $DATA runlist does not cover its data size")
)

// ErrSystemFile: the file is one of the NTFS metadata files (MFT records below
// 16: $MFT, $LogFile, $Bitmap, ...). Writing them in place would bypass the
// fixups and the allocation bookkeeping.
var ErrSystemFile = errors.New("ntfs: NTFS metadata file; refused")

// ErrStaleReference: a directory entry on the path names an MFT record whose
// sequence number differs from the one in the reference, so the record was
// freed and reused since the entry was written and would map ANOTHER file.
var ErrStaleReference = errors.New("ntfs: directory entry refers to a reused MFT record (stale sequence number); refused")

// firstUserRecord is the first MFT record number that is not reserved for
// NTFS metadata.
const firstUserRecord = 16

// volumeEnd returns the absolute byte offset one past the NTFS volume, from the
// boot sector's total-sector count; ok is false when the count is absent or
// does not fit.
func (r *realNTFS) volumeEnd() (int64, bool) {
	if r.boot.totalSectors == 0 || r.boot.totalSectors > 1<<62 {
		return 0, false
	}
	n, ok := mulCheck(int64(r.boot.totalSectors), int64(r.boot.bytesPerSector))
	if !ok {
		return 0, false
	}
	return addCheck(n, r.partOffset)
}

// maxExtents bounds the extents one call returns; a hostile runlist cannot make
// the result larger. Exceeding it wraps ErrTooLarge.
const maxExtents = 1 << 20

// Volume-flag bits of $VOLUME_INFORMATION (record 3, attribute 0x70).
const (
	// VolumeFlagDirty is VOLUME_IS_DIRTY: the volume was not cleanly dismounted.
	VolumeFlagDirty uint16 = 0x0001
	// VolumeFlagResizeLogFile is VOLUME_RESIZE_LOG_FILE.
	VolumeFlagResizeLogFile uint16 = 0x0002
	// VolumeFlagModifiedByChkdsk is VOLUME_MODIFIED_BY_CHKDSK.
	VolumeFlagModifiedByChkdsk uint16 = 0x8000
)

// Extent is one physically contiguous piece of a file's data: Length bytes of
// the file starting at FileOffset live at byte DiskOffset of the device the
// volume was opened on (the volume base is included).
type Extent struct {
	FileOffset int64
	DiskOffset int64
	Length     int64
}

// ExtentMapper is implemented by the filesystem Open and OpenReader return for
// a genuine NTFS volume:
//
//	if m, ok := fs.(ntfs.ExtentMapper); ok {
//	    if dirty, _ := m.Dirty(); !dirty { ex, err := m.Extents("/Windows/System32/config/SYSTEM") ... }
//	}
type ExtentMapper interface {
	// Extents returns the extents of the unnamed $DATA of the file at path,
	// covering [0, size) exactly in file order, clipped to the data size (not
	// the allocated size), adjacent runs coalesced. An empty non-resident file
	// yields no extents. Refusals are the typed errors above.
	Extents(path string) ([]Extent, error)
	// VolumeFlags returns the $VOLUME_INFORMATION flags word.
	VolumeFlags() (uint16, error)
	// Dirty reports VolumeFlagDirty: true means the volume was not cleanly
	// shut down and a caller must not patch it in place.
	Dirty() (bool, error)
}

var _ ExtentMapper = (*realNTFS)(nil)

// Extents implements ExtentMapper.
func (r *realNTFS) Extents(p string) ([]Extent, error) {
	rec, fr, err := r.resolve(p, true)
	if err != nil {
		return nil, err
	}
	return r.recordExtents(rec, fr, p)
}

// InitializedExtentMapper is implemented by the filesystem Open and OpenReader
// return for a genuine NTFS volume. It maps the files Extents refuses with
// ErrUninitialized: Windows allocates some files, registry hives among them,
// larger than what it has written to them so far.
type InitializedExtentMapper interface {
	// InitializedExtents returns the extents of [0, size), as Extents does and
	// with its other refusals, and the initialized size, at most the data size.
	//
	// The bytes of the file from initialized on are zeros WHATEVER the clusters
	// of the extents hold: a caller that reads the device must supply those
	// zeros itself, and must not write there, because the bytes would not
	// become part of the file.
	InitializedExtents(path string) (extents []Extent, initialized int64, err error)
}

var _ InitializedExtentMapper = (*realNTFS)(nil)

// InitializedExtents implements InitializedExtentMapper.
func (r *realNTFS) InitializedExtents(p string) ([]Extent, int64, error) {
	rec, fr, err := r.resolve(p, true)
	if err != nil {
		return nil, 0, err
	}
	return r.initializedExtents(rec, fr, p)
}

// initializedExtents is recordExtents on a copy of fr whose unnamed $DATA is
// declared initialized up to its data size, so that every other refusal stands.
func (r *realNTFS) initializedExtents(rec uint64, fr *fileRecord, p string) ([]Extent, int64, error) {
	whole := *fr
	whole.attrs = slices.Clone(fr.attrs)
	var initialized uint64
	for i := range whole.attrs {
		if a := &whole.attrs[i]; a.typeCode == attrData && a.name == "" {
			initialized = min(a.initSize, a.realSize)
			a.initSize = a.realSize
			break
		}
	}
	ext, err := r.recordExtents(rec, &whole, p)
	if err != nil {
		return nil, 0, err
	}
	return ext, int64(initialized), nil // the data size, at most 2^62, was checked
}

// recordExtents maps the unnamed $DATA of MFT record rec, refusing the
// metadata files.
func (r *realNTFS) recordExtents(rec uint64, fr *fileRecord, p string) ([]Extent, error) {
	if rec < firstUserRecord {
		return nil, fmt.Errorf("%w: %q is MFT record %d", ErrSystemFile, p, rec)
	}
	if fr.baseRecord != 0 {
		return nil, fmt.Errorf("ntfs: %q is an extension record of record %d, not a file", p, fr.baseRecord)
	}
	if fr.flags&fileRecordInUse == 0 {
		return nil, fmt.Errorf("ntfs: %q is a deleted (not in use) MFT record", p)
	}
	if fr.isDir() {
		return nil, fmt.Errorf("ntfs: %q is a directory", p)
	}
	for i := range fr.attrs {
		if a := &fr.attrs[i]; a.typeCode == attrData && a.name == "" {
			return r.attrExtents(a)
		}
	}
	return nil, fmt.Errorf("ntfs: %q has no $DATA", p)
}

// attrExtents maps one $DATA attribute; the refusals are checked before any
// offset is computed.
func (r *realNTFS) attrExtents(a *attribute) ([]Extent, error) {
	if a.flags&attrFlagEncrypted != 0 {
		return nil, ErrEncrypted
	}
	if !a.nonResident {
		return nil, ErrResident
	}
	// A sparse-flagged stream also carries a compression unit; it is plain
	// clusters plus holes, and only a hole inside the size is refused below.
	if a.flags&attrFlagCompressed != 0 {
		return nil, ErrCompressed
	}
	if a.startVCN != 0 || a.vcnGap {
		return nil, fmt.Errorf("%w: fragments are not contiguous from VCN 0", ErrIncomplete)
	}
	if a.initSize < a.realSize {
		return nil, fmt.Errorf("%w: %d < %d", ErrUninitialized, a.initSize, a.realSize)
	}
	if a.realSize > 1<<62 {
		return nil, fmt.Errorf("ntfs: data size %d too large", a.realSize)
	}
	cs := r.boot.clusterSize()
	if cs <= 0 {
		return nil, fmt.Errorf("ntfs: invalid cluster size")
	}
	volEnd, volOK := r.volumeEnd()
	remaining := int64(a.realSize)
	var out []Extent
	var fileOff int64
	for _, run := range a.runs {
		if remaining == 0 {
			break
		}
		runBytes, ok := mulCheck(run.lengthClusters, cs)
		if !ok {
			return nil, fmt.Errorf("ntfs: run byte count overflow")
		}
		n := min(runBytes, remaining)
		if n <= 0 {
			continue
		}
		if run.sparse {
			return nil, ErrSparse
		}
		base, ok := mulCheck(run.startCluster, cs)
		if ok {
			base, ok = addCheck(base, r.partOffset)
		}
		if !ok || base < 0 {
			return nil, fmt.Errorf("ntfs: run absolute offset overflow")
		}
		if !volOK {
			return nil, fmt.Errorf("ntfs: boot sector total-sector count %d unusable; cannot bound runs by the volume", r.boot.totalSectors)
		}
		if last, ok := addCheck(base, n); !ok || last > volEnd {
			return nil, fmt.Errorf("ntfs: run of %d bytes at cluster %d lies past the end of the volume", n, run.startCluster)
		}
		if !r.backed(base, n) {
			return nil, fmt.Errorf("ntfs: run of %d bytes at cluster %d lies past the end of the image", n, run.startCluster)
		}
		if k := len(out) - 1; k >= 0 && out[k].DiskOffset+out[k].Length == base {
			out[k].Length += n
		} else {
			if len(out) >= maxExtents {
				return nil, fmt.Errorf("ntfs: more than %d extents: %w", maxExtents, ErrTooLarge)
			}
			out = append(out, Extent{FileOffset: fileOff, DiskOffset: base, Length: n})
		}
		fileOff += n
		remaining -= n
	}
	if remaining > 0 {
		return nil, fmt.Errorf("%w: %d bytes unmapped", ErrIncomplete, remaining)
	}
	return out, nil
}

// VolumeFlags implements ExtentMapper: $Volume (record 3) $VOLUME_INFORMATION,
// content offset 0x0A.
func (r *realNTFS) VolumeFlags() (uint16, error) {
	fr, err := r.readFileRecord(3)
	if err != nil {
		return 0, err
	}
	for i := range fr.attrs {
		if a := &fr.attrs[i]; a.typeCode == attrVolumeInformation && !a.nonResident {
			if len(a.residentData) < 12 {
				return 0, fmt.Errorf("ntfs: $VOLUME_INFORMATION is %d bytes, want at least 12", len(a.residentData))
			}
			return binary.LittleEndian.Uint16(a.residentData[10:]), nil
		}
	}
	return 0, fmt.Errorf("ntfs: $Volume has no resident $VOLUME_INFORMATION")
}

// Dirty implements ExtentMapper.
func (r *realNTFS) Dirty() (bool, error) {
	f, err := r.VolumeFlags()
	if err != nil {
		return false, err
	}
	return f&VolumeFlagDirty != 0, nil
}
