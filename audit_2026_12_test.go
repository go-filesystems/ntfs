// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) the go-filesystems/ntfs authors

package filesystem_ntfs

// Regression tests for the 2026-12-11 audit. Each one was written to fail on
// the code the audit read.

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	filesystem "github.com/go-filesystems/interface"
)

// openPatched builds the synthetic image, lets patch rewrite it, and opens it.
func openPatched(t *testing.T, patch func(img []byte)) *realNTFS {
	t.Helper()
	p := filepath.Join(t.TempDir(), "patched.ntfs")
	buildSyntheticNTFS(t, p)
	img, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	patch(img)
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

// putRec overwrites MFT record n of the synthetic image.
func putRec(img []byte, n int, rec []byte) {
	copy(img[int64(tMFTCluster)*tClusterSize+int64(n)*tMFTRecordSize:], rec)
}

// ---- L14: the fixup is mandatory, and its stride is 512 ----

func TestAudit_applyFixup_requiresExactCount(t *testing.T) {
	good := buildFileRecord(false, nil)
	if err := applyFixup(append([]byte(nil), good...), 0x30, 3); err != nil {
		t.Fatalf("well-formed record refused: %v", err)
	}
	for _, c := range []uint16{0, 1, 2, 4, 0xFFFF} {
		if err := applyFixup(append([]byte(nil), good...), 0x30, c); err == nil {
			t.Errorf("usaCount=%d accepted for a 1024-byte record (want 3)", c)
		}
	}
	if err := applyFixup(make([]byte, 1000), 0x30, 3); err == nil {
		t.Error("buffer that is not a whole number of 512-byte sectors accepted")
	}
}

func TestAudit_applyFixup_oddOrOverlappingOffset(t *testing.T) {
	good := buildFileRecord(false, nil)
	for _, off := range []uint16{0, 2, 0x31, 508, 0xFFFF} {
		if err := applyFixup(append([]byte(nil), good...), off, 3); err == nil {
			t.Errorf("usaOffset=%#x accepted", off)
		}
	}
}

// A record whose USA count is zero used to skip the torn-write check entirely
// and be parsed as if protected.
func TestAudit_parseFileRecord_zeroUSACountRefused(t *testing.T) {
	r := &realNTFS{boot: bootSector{bytesPerSector: 512, sectorsPerCluster: 1}}
	rec := buildFileRecord(false, nil)
	binary.LittleEndian.PutUint16(rec[0x06:], 0)
	if _, err := r.parseFileRecord(rec); err == nil {
		t.Error("FILE record with usaCount=0 was parsed unprotected")
	}
}

// 4Kn volumes (bytesPerSector 4096) still protect in 512-byte strides; the
// old code used bytesPerSector as the stride and read the wrong words.
func TestAudit_parseFileRecord_4KnStride(t *testing.T) {
	r := &realNTFS{boot: bootSector{bytesPerSector: 4096, sectorsPerCluster: 1}}
	var ab attrBuilder
	ab.addResident(attrStandardInformation, "", stdInfo())
	rec := buildFileRecord(false, ab.finish())
	if _, err := r.parseFileRecord(rec); err != nil {
		t.Fatalf("4Kn record refused: %v", err)
	}
}

// ---- M17: uint32 lengths must not become negative ints ----

func TestAudit_parseIndexEntriesAt_hugeOffset(t *testing.T) {
	for _, off := range []uint32{0x80000000, 0xFFFFFFF0, 0xFFFFFFFF} {
		if _, err := parseIndexEntriesAt(make([]byte, 64), off); err == nil {
			t.Errorf("firstOff=%#x accepted", off)
		}
	}
}

func TestAudit_parseFileRecord_hugeAllocatedSize(t *testing.T) {
	r := &realNTFS{boot: bootSector{bytesPerSector: 512, sectorsPerCluster: 1}}
	if _, err := r.parseFileRecord(recWithStdInfo()); err != nil {
		t.Fatalf("control record refused: %v", err)
	}
	for _, v := range []uint32{0, 512, 1023, 1025, 0x80000000, 0xFFFFFFFF} {
		rec := recWithStdInfo()
		binary.LittleEndian.PutUint32(rec[0x1C:], v)
		if _, err := r.parseFileRecord(rec); err == nil {
			t.Errorf("allocated size %#x accepted", v)
		}
	}
	// Used size larger than the record.
	rec := recWithStdInfo()
	binary.LittleEndian.PutUint32(rec[0x18:], 1025)
	if _, err := r.parseFileRecord(rec); err == nil {
		t.Error("used size beyond allocated size accepted")
	}
}

// ---- writes: a typed refusal ----

func TestAudit_mutatorsReturnTypedReadOnlyError(t *testing.T) {
	r := openSynthReader(t)
	calls := map[string]error{
		"WriteFile":  r.WriteFile("/x", nil, 0o644),
		"MkDir":      r.MkDir("/d", 0o755),
		"DeleteFile": r.DeleteFile("/hello.txt"),
		"DeleteDir":  r.DeleteDir("/dir"),
		"Rename":     r.Rename("/hello.txt", "/h2"),
		"Symlink":    r.Symlink("/hello.txt", "/l"),
		"SetLabel":   r.SetLabel("X"),
		"Grow":       r.Grow(1 << 20),
		"Shrink":     r.Shrink(1 << 10),
		"Resize":     r.Resize(1 << 20),
		"Compact":    r.Compact(),
	}
	for op, err := range calls {
		if !errors.Is(err, ErrReadOnlyVolume) {
			t.Errorf("%s: %v is not ErrReadOnlyVolume", op, err)
			continue
		}
		var ro *ReadOnlyError
		if !errors.As(err, &ro) || ro.Op != op {
			t.Errorf("%s: errors.As gave %+v", op, ro)
		}
	}
}

// ---- Stat / ListDir on reparse points ----

func linkImage(t *testing.T) *realNTFS {
	return openPatched(t, func(img []byte) {
		var ab attrBuilder
		ab.addResident(attrStandardInformation, "", stdInfo())
		ab.addResident(attrFileName, "", fileNameAttrBody(tRecRoot, ".", true))
		ab.addResident(attrIndexRoot, "$I30", indexRootBody([]indexEntry{
			{mftRef: tRecHello, name: "hello.txt"},
			{mftRef: tRecDir, name: "dir", isDir: true},
			{mftRef: 27, name: "lnk", isLink: true},
		}))
		putRec(img, tRecRoot, buildFileRecord(true, ab.finish()))

		var lb attrBuilder
		lb.addResident(attrStandardInformation, "", stdInfo())
		lb.addResident(attrFileName, "", fileNameAttrBody(tRecRoot, "lnk", false))
		rp := make([]byte, 8)
		binary.LittleEndian.PutUint32(rp, reparseTagSymlink)
		lb.addResident(attrReparsePoint, "", rp)
		putRec(img, 27, buildFileRecord(false, lb.finish()))
	})
}

func TestAudit_statReportsSymlink(t *testing.T) {
	r := linkImage(t)
	st, err := r.Stat("/lnk")
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&0o170000 != 0o120000 {
		t.Errorf("Stat(/lnk) mode %#o is not a symlink", st.Mode())
	}
	st, err = r.Stat("/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&0o170000 != 0o100000 {
		t.Errorf("Stat(/hello.txt) mode %#o is not a regular file", st.Mode())
	}
}

func TestAudit_listDirReportsSymlinkType(t *testing.T) {
	r := linkImage(t)
	ents, err := r.ListDir("/")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint8{}
	for _, e := range ents {
		got[e.Name()] = e.FileType()
	}
	if got["lnk"] != 7 || got["hello.txt"] != 8 || got["dir"] != 2 {
		t.Errorf("file types = %v, want lnk=7 hello.txt=8 dir=2", got)
	}
	var _ filesystem.DirEntry = ents[0]
}

// ---- case-insensitive lookup ----

func TestAudit_lookupIsCaseInsensitive(t *testing.T) {
	r := openSynthReader(t)
	for _, p := range []string{"/HELLO.TXT", "/Hello.Txt", "/DIR/BIG.BIN"} {
		if _, err := r.Stat(p); err != nil {
			t.Errorf("Stat(%q): %v", p, err)
		}
	}
	if _, err := r.Stat("/hello.tx"); err == nil {
		t.Error("a different name resolved")
	}
}

// An exact match wins over a case-folded one (POSIX-namespace names may
// differ only by case).
func TestAudit_exactNameBeatsFoldedName(t *testing.T) {
	r := openPatched(t, func(img []byte) {
		var ab attrBuilder
		ab.addResident(attrStandardInformation, "", stdInfo())
		ab.addResident(attrFileName, "", fileNameAttrBody(tRecRoot, ".", true))
		ab.addResident(attrIndexRoot, "$I30", indexRootBody([]indexEntry{
			{mftRef: tRecDir, name: "ab", isDir: true},
			{mftRef: tRecHello, name: "AB"},
		}))
		putRec(img, tRecRoot, buildFileRecord(true, ab.finish()))
	})
	st, err := r.Stat("/AB")
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&0o170000 != 0o100000 {
		t.Errorf("Stat(/AB) resolved the folded entry (mode %#o)", st.Mode())
	}
}

func TestAudit_foldNameUsesTable(t *testing.T) {
	table := make([]uint16, upcaseEntries)
	for i := range table {
		table[i] = uint16(i)
	}
	table['x'] = 'y' // an exotic volume: x folds to y
	if foldName(table, "x") != foldName(table, "y") {
		t.Error("table not applied")
	}
	if foldName(nil, "abc") != "ABC" {
		t.Error("nil-table fallback is not simple upper-casing")
	}
	r := &realNTFS{}
	r.upcaseOnce.Do(func() { r.upcase = table })
	if !r.namesEqual("x", "y") || r.namesEqual("x", "z") {
		t.Error("namesEqual ignores the volume table")
	}
}

// ---- $UpCase bomb: a hostile realSize must be refused before any read ----

func TestBomb_UpCaseHugeRealSizeRefused(t *testing.T) {
	for _, size := range []uint64{1 << 40, upcaseBytes + 1, upcaseBytes - 1, 0} {
		r := openPatched(t, func(img []byte) {
			var ab attrBuilder
			ab.addResident(attrStandardInformation, "", stdInfo())
			ab.addNonResident(attrData, "", size, runlistSingle(1, tBigCluster))
			putRec(img, mftRecordUpCase, buildFileRecord(false, ab.finish()))
		})
		var tbl []uint16
		n := totalAlloc(func() { tbl = r.loadUpCase() })
		if tbl != nil {
			t.Errorf("realSize %d: table loaded", size)
		}
		if n >= bombBudget {
			t.Errorf("realSize %d: allocated %d bytes before refusing", size, n)
		}
		// Lookup still works through the fallback.
		if !r.namesEqual("a", "A") {
			t.Errorf("realSize %d: fallback folding broken", size)
		}
	}
}

// ---- dirty flag ----

func volumeInfoImage(t *testing.T, flags uint16, add bool) *realNTFS {
	return openPatched(t, func(img []byte) {
		var ab attrBuilder
		ab.addResident(attrStandardInformation, "", stdInfo())
		ab.addResident(0x60, "", utf16le("SYNTHVOL"))
		if add {
			vi := make([]byte, 12)
			binary.LittleEndian.PutUint16(vi[10:], flags)
			ab.addResident(attrVolumeInformation, "", vi)
		}
		putRec(img, tRecVolume, buildFileRecord(false, ab.finish()))
	})
}

func TestAudit_VolumeDirty(t *testing.T) {
	for _, c := range []struct {
		flags uint16
		add   bool
		want  bool
	}{{1, true, true}, {0x8000, true, false}, {0, true, false}, {0, false, false}} {
		r := volumeInfoImage(t, c.flags, c.add)
		got, err := r.VolumeDirty()
		if err != nil || got != c.want {
			t.Errorf("flags=%#x add=%v: got (%v,%v), want %v", c.flags, c.add, got, err, c.want)
		}
	}
	var fs filesystem.Filesystem = volumeInfoImage(t, 1, true)
	if d, ok := fs.(DirtyReporter); !ok {
		t.Error("DirtyReporter not implemented")
	} else if dirty, _ := d.VolumeDirty(); !dirty {
		t.Error("interface call lost the flag")
	}
}

// ---- fuzz targets (corpus under testdata/fuzz) ----

func FuzzApplyFixup(f *testing.F) {
	f.Add(buildFileRecord(false, nil), uint16(0x30), uint16(3))
	f.Add(make([]byte, 4096), uint16(0x30), uint16(9))
	f.Add([]byte{}, uint16(0), uint16(0))
	f.Fuzz(func(t *testing.T, buf []byte, off, cnt uint16) {
		if len(buf) > 1<<16 {
			return
		}
		_ = applyFixup(buf, off, cnt)
	})
}

func FuzzParseIndexEntriesAt(f *testing.F) {
	f.Add(indexRootBody([]indexEntry{{mftRef: 24, name: "a"}})[0x10:], uint32(0x10))
	f.Add(make([]byte, 64), uint32(0xFFFFFFF0))
	f.Add([]byte{}, uint32(0))
	f.Fuzz(func(t *testing.T, buf []byte, off uint32) {
		if len(buf) > 1<<16 {
			return
		}
		_, _ = parseIndexEntriesAt(buf, off)
	})
}
