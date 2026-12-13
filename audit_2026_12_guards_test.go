// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) the go-filesystems/ntfs authors

package filesystem_ntfs

// One test per refusal added by the 2026-12-11 audit fixes, each built so that
// ONLY that refusal stops the input (the neighbouring guards would otherwise
// mask its removal).

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// openBytes writes img to a file and opens it as a realNTFS.
func openBytes(t *testing.T, img []byte) *realNTFS {
	t.Helper()
	p := filepath.Join(t.TempDir(), "img.ntfs")
	if err := os.WriteFile(p, img, 0o600); err != nil {
		t.Fatal(err)
	}
	fs, err := Open(p, 0)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { fs.Close() })
	r, ok := fs.(*realNTFS)
	if !ok {
		t.Fatalf("Open returned %T, want *realNTFS", fs)
	}
	return r
}

// An all-zero buffer carries a matching USN (0) in every tail, so the only
// thing that can refuse it is the structural check on the USA itself.
func TestAudit_applyFixup_eachRefusalAlone(t *testing.T) {
	for _, c := range []struct {
		name string
		size int
		off  uint16
		cnt  uint16
	}{
		{"size not a sector multiple", 1000, 0x30, 2},
		{"empty buffer", 0, 0x30, 1},
		{"count one short", 1024, 0x30, 2},
		{"count zero", 1024, 0x30, 0},
		{"odd offset", 1024, 0x31, 3},
		{"offset in header (0)", 1024, 0, 3},
		{"offset in header (2)", 1024, 2, 3},
		{"offset in header (4)", 1024, 4, 3},
		{"array overlaps first sector tail", 1024, 506, 3},
		{"array ends exactly on the tail word", 1024, 508, 3},
	} {
		if err := applyFixup(make([]byte, c.size), c.off, c.cnt); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
	// The same zero buffer with a legal layout is accepted: the refusals above
	// are not the fixup refusing zeros.
	if err := applyFixup(make([]byte, 1024), 0x30, 3); err != nil {
		t.Errorf("legal layout refused: %v", err)
	}
	if err := applyFixup(make([]byte, 1024), 6, 3); err != nil {
		t.Errorf("offset 6 refused: %v", err)
	}
	if err := applyFixup(make([]byte, 1024), 504, 3); err != nil {
		t.Errorf("offset 504 (array ends at 510) refused: %v", err)
	}
}

func recWithStdInfo() []byte {
	var ab attrBuilder
	ab.addResident(attrStandardInformation, "", stdInfo())
	return buildFileRecord(false, ab.finish())
}

// A torn write (tail word differs from the USN) must fail the parse.
func TestAudit_parseFileRecord_tornWriteRefused(t *testing.T) {
	r := &realNTFS{boot: bootSector{bytesPerSector: 512, sectorsPerCluster: 1}}
	if _, err := r.parseFileRecord(recWithStdInfo()); err != nil {
		t.Fatalf("control record refused: %v", err)
	}
	rec := recWithStdInfo()
	rec[510] ^= 0xFF
	if _, err := r.parseFileRecord(rec); err == nil {
		t.Error("record with a torn first sector parsed")
	}
}

// An attribute length of 0, or one running past the record, is refused by the
// length check itself (nothing else sees it first).
func TestAudit_parseFileRecord_attributeLengthRefused(t *testing.T) {
	r := &realNTFS{boot: bootSector{bytesPerSector: 512, sectorsPerCluster: 1}}
	for _, v := range []uint32{0, 1 << 31, 0xFFFFFFFF, 1024, 1024 - 0x38 + 1} {
		rec := recWithStdInfo()
		first := int(binary.LittleEndian.Uint16(rec[0x14:]))
		binary.LittleEndian.PutUint32(rec[first+4:], v)
		if _, err := r.parseFileRecord(rec); err == nil {
			t.Errorf("attribute length %#x accepted", v)
		}
	}
}

// A torn INDX block fails the listing instead of yielding its entries.
func TestAudit_listDir_tornINDXRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "indx.ntfs")
	buildSyntheticNTFSWithIndexAlloc(t, p)
	img, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	r := openBytes(t, img)
	if es, err := r.ListDir("/"); err != nil || len(es) != 1 {
		t.Fatalf("control listing: %v, %v", es, err)
	}
	const indxCluster = 20
	img[indxCluster*tClusterSize+510] ^= 0xFF
	r2 := openBytes(t, img)
	if es, err := r2.ListDir("/"); err == nil {
		t.Errorf("torn INDX block listed: %v", es)
	}
}

// ---- $UpCase ----

// upcaseImage returns the synthetic image extended with a 128 KiB table in which
// 'x' folds to 'y', and $UpCase (record 10) pointing at it with the given
// realSize and run length.
func upcaseImage(t *testing.T, realSize uint64, clusters int64) *realNTFS {
	t.Helper()
	p := filepath.Join(t.TempDir(), "up.ntfs")
	buildSyntheticNTFS(t, p)
	img, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lcn := int64(len(img)) / tClusterSize
	table := make([]byte, upcaseBytes)
	for i := 0; i < upcaseEntries; i++ {
		binary.LittleEndian.PutUint16(table[i*2:], uint16(i))
	}
	binary.LittleEndian.PutUint16(table['x'*2:], 'y')
	img = append(img, table...)
	var ab attrBuilder
	ab.addResident(attrStandardInformation, "", stdInfo())
	ab.addNonResident(attrData, "", realSize, runlistSingle(clusters, lcn))
	putRec(img, mftRecordUpCase, buildFileRecord(false, ab.finish()))
	return openBytes(t, img)
}

func TestAudit_upcaseLoadedFromVolume(t *testing.T) {
	r := upcaseImage(t, upcaseBytes, upcaseBytes/tClusterSize)
	if r.loadUpCase() == nil {
		t.Fatal("a conforming $UpCase was not loaded")
	}
	if !r.namesEqual("x", "y") {
		t.Error("the volume's table was not used for lookup")
	}
	if r.namesEqual("x", "z") {
		t.Error("unrelated names compared equal")
	}
}

// The run covers the whole table but realSize says otherwise, and the converse:
// a conforming realSize over a run that is too short to hold it.
func TestAudit_upcaseSizeMismatchRefused(t *testing.T) {
	for _, c := range []struct {
		name     string
		realSize uint64
		clusters int64
	}{
		{"realSize one byte over", upcaseBytes + 1, upcaseBytes/tClusterSize + 1},
		{"realSize one byte under", upcaseBytes - 1, upcaseBytes / tClusterSize},
		{"right size, run too short", upcaseBytes, 1},
		{"zero size", 0, upcaseBytes / tClusterSize},
	} {
		r := upcaseImage(t, c.realSize, c.clusters)
		if r.loadUpCase() != nil {
			t.Errorf("%s: table loaded", c.name)
		}
	}
}

// A realSize that a sparse run can satisfy must be refused before any buffer
// is built: the cost of the refusal is what the bomb budget measures.
func TestBomb_UpCaseSparseHugeRefusedBeforeRead(t *testing.T) {
	const clusters = 1 << 19 // 256 MiB at 512-byte clusters
	r := openPatched(t, func(img []byte) {
		var ab attrBuilder
		ab.addResident(attrStandardInformation, "", stdInfo())
		ab.addNonResident(attrData, "", uint64(clusters)*tClusterSize, []byte{0x03, 0x00, 0x00, 0x08, 0x00})
		putRec(img, mftRecordUpCase, buildFileRecord(false, ab.finish()))
	})
	var tbl []uint16
	n := totalAlloc(func() { tbl = r.loadUpCase() })
	if tbl != nil {
		t.Error("table loaded")
	}
	if n >= bombBudget {
		t.Errorf("allocated %d bytes before refusing the size", n)
	}
}

func TestAudit_upcaseUnreadableRecordFallsBack(t *testing.T) {
	r := openPatched(t, func(img []byte) {
		putRec(img, mftRecordUpCase, make([]byte, tMFTRecordSize))
	})
	if r.loadUpCase() != nil {
		t.Error("table from an unreadable record")
	}
	if !r.namesEqual("a", "A") {
		t.Error("fallback folding broken")
	}
}

func TestAudit_foldNameNilTableUpperCases(t *testing.T) {
	if got := foldName(nil, "mIxEd"); got != "MIXED" {
		t.Errorf("foldName(nil) = %q", got)
	}
	if foldName(nil, "") != "" {
		t.Error("empty name changed")
	}
}

// Identical names are equal without consulting (or loading) $UpCase.
func TestAudit_namesEqualIdenticalSkipsTable(t *testing.T) {
	r := &realNTFS{}
	if !r.namesEqual("same", "same") {
		t.Fatal("identical names unequal")
	}
	ran := false
	r.upcaseOnce.Do(func() { ran = true })
	if !ran {
		t.Error("$UpCase was loaded to compare identical names")
	}
}

// ---- dirty flag ----

func TestAudit_VolumeDirty_unreadableOrShortRefused(t *testing.T) {
	r := openPatched(t, func(img []byte) {
		putRec(img, tRecVolume, make([]byte, tMFTRecordSize))
	})
	if d, err := r.VolumeDirty(); err == nil || d {
		t.Errorf("unreadable $Volume: (%v, %v)", d, err)
	}
	r = openPatched(t, func(img []byte) {
		var ab attrBuilder
		ab.addResident(attrStandardInformation, "", stdInfo())
		ab.addResident(attrVolumeInformation, "", make([]byte, 11))
		putRec(img, tRecVolume, buildFileRecord(false, ab.finish()))
	})
	if d, err := r.VolumeDirty(); err == nil || d {
		t.Errorf("11-byte $VOLUME_INFORMATION: (%v, %v)", d, err)
	}
}
