// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) the go-filesystems/ntfs authors

package filesystem_ntfs

// Volume-level metadata of a real NTFS volume: the read-only error contract,
// the $UpCase table behind case-insensitive lookup, and the dirty flag of
// $Volume. Sources: the Linux-NTFS documentation (flatcap.github.io/linux-ntfs)
// pages for $UpCase, $Volume and $VOLUME_INFORMATION, cross-checked with
// ntfs-3g (libntfs-3g/unistr.c ntfs_upcase_table_build, volume.c).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

// ErrReadOnlyVolume is wrapped by every mutating call on a real NTFS volume.
// Test it with errors.Is; the concrete error is a *ReadOnlyError naming the
// operation.
//
// Audit 2026-12-11 asked whether the driver is really read/write. It is not,
// for genuine NTFS: writing needs an MFT-record allocator, B+-tree index
// maintenance, $Bitmap/$MFT growth and $LogFile-consistent updates, none of
// which exists yet. Rather than a bare string, each refusal is typed and tracked
// by the issue listed in the README. The private NTFSIMG1 format (Format,
// and images created by it) remains writable.
var ErrReadOnlyVolume = errors.New("ntfs: real-NTFS volumes are read-only in this driver")

// ReadOnlyError is the typed refusal a real NTFS volume gives a mutation.
type ReadOnlyError struct {
	Op string // the refused method, e.g. "WriteFile"
}

func (e *ReadOnlyError) Error() string {
	return "ntfs: " + e.Op + ": real-NTFS volumes are read-only in this driver"
}

// Is reports ErrReadOnlyVolume so errors.Is(err, ErrReadOnlyVolume) holds.
func (e *ReadOnlyError) Is(target error) bool { return target == ErrReadOnlyVolume }

// Unwrap exposes ErrReadOnlyVolume.
func (e *ReadOnlyError) Unwrap() error { return ErrReadOnlyVolume }

func readOnly(op string) error { return &ReadOnlyError{Op: op} }

// ---- $UpCase ----

const (
	mftRecordVolume = 3
	mftRecordUpCase = 10
	// upcaseEntries is the size of $UpCase: one uint16 per UTF-16 code unit.
	upcaseEntries = 65536
	upcaseBytes   = upcaseEntries * 2

	attrVolumeInformation = 0x70
	// volumeIsDirty is VOLUME_IS_DIRTY in $VOLUME_INFORMATION.Flags.
	volumeIsDirty = 0x0001
)

// loadUpCase reads $UpCase (MFT record 10) once. It returns nil when the table
// is absent, mis-sized or unreadable; callers then fall back to Unicode simple
// case folding. A non-conforming size is refused BEFORE any read, so a hostile
// realSize cannot size an allocation.
func (r *realNTFS) loadUpCase() []uint16 {
	r.upcaseOnce.Do(func() {
		fr, err := r.readFileRecord(mftRecordUpCase)
		if err != nil {
			return
		}
		for i := range fr.attrs {
			a := &fr.attrs[i]
			if a.typeCode != attrData || a.name != "" {
				continue
			}
			if a.realSize != upcaseBytes {
				return
			}
			b, err := r.readAttrData(a)
			if err != nil || len(b) != upcaseBytes {
				return
			}
			t := make([]uint16, upcaseEntries)
			for j := range t {
				t[j] = binary.LittleEndian.Uint16(b[j*2:])
			}
			r.upcase = t
			return
		}
	})
	return r.upcase
}

// foldName maps a name through the volume's $UpCase table (one UTF-16 code
// unit at a time, as NTFS does), or through simple case folding when the table
// is unavailable (strings.ToUpper: Unicode upper-casing, not full case folding).
func foldName(table []uint16, s string) string {
	if table == nil {
		return strings.ToUpper(s)
	}
	u := utf16.Encode([]rune(s))
	for i, c := range u {
		u[i] = table[c]
	}
	return string(utf16.Decode(u))
}

// namesEqual reports whether two names are the same file name on this volume.
func (r *realNTFS) namesEqual(a, b string) bool {
	if a == b {
		return true
	}
	t := r.loadUpCase()
	return foldName(t, a) == foldName(t, b)
}

// ---- dirty flag ----

// DirtyReporter is implemented by the filesystem Open returns for a real NTFS
// volume. A volume whose dirty bit is set was not cleanly unmounted (or
// Windows scheduled chkdsk): its metadata may disagree with $LogFile, which
// this driver does not replay, so reads can be stale or inconsistent.
//
//	if d, ok := fs.(ntfs.DirtyReporter); ok {
//	    dirty, err := d.VolumeDirty()
//	}
type DirtyReporter interface {
	VolumeDirty() (bool, error)
}

var _ DirtyReporter = (*realNTFS)(nil)

// VolumeDirty reports the VOLUME_IS_DIRTY flag of $Volume's $VOLUME_INFORMATION.
func (r *realNTFS) VolumeDirty() (bool, error) {
	fr, err := r.readFileRecord(mftRecordVolume)
	if err != nil {
		return false, err
	}
	for i := range fr.attrs {
		a := &fr.attrs[i]
		if a.typeCode != attrVolumeInformation || a.nonResident {
			continue
		}
		// 8 reserved bytes, major, minor, then the 16-bit flags word.
		if len(a.residentData) < 12 {
			return false, fmt.Errorf("ntfs: short $VOLUME_INFORMATION (%d bytes)", len(a.residentData))
		}
		return binary.LittleEndian.Uint16(a.residentData[10:])&volumeIsDirty != 0, nil
	}
	return false, nil
}

// ---- reparse classification ----

// linkTag returns the reparse tag of fr when it is a symbolic link or a
// junction (the two tags ReadLink resolves), and ok=false otherwise.
func linkTag(fr *fileRecord) (uint32, bool) {
	for i := range fr.attrs {
		a := &fr.attrs[i]
		if a.typeCode != attrReparsePoint || a.nonResident || len(a.residentData) < 4 {
			continue
		}
		tag := binary.LittleEndian.Uint32(a.residentData)
		return tag, isLinkTag(tag)
	}
	return 0, false
}

func isLinkTag(tag uint32) bool {
	return tag == reparseTagSymlink || tag == reparseTagMountPoint
}
