package filesystem_ntfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func extentsTestVolume() *realNTFS {
	// 4 KiB clusters, an image of 64 clusters.
	return &realNTFS{f: &memDisk{data: make([]byte, 64*4096)}, partOffset: 8192,
		boot: bootSector{bytesPerSector: 512, sectorsPerCluster: 8, totalSectors: 64 * 8}}
}

func nonRes(size uint64, runs ...dataRun) *attribute {
	return &attribute{typeCode: attrData, nonResident: true, realSize: size, initSize: size, runs: runs}
}

func TestAttrExtentsMapsAndCoalesces(t *testing.T) {
	r := extentsTestVolume()
	// Runs: clusters 4..5, 6..7 (adjacent on disk: coalesced), 20 (a fragment).
	a := nonRes(4096*5-100,
		dataRun{lengthClusters: 2, startCluster: 4},
		dataRun{lengthClusters: 2, startCluster: 6},
		dataRun{lengthClusters: 3, startCluster: 20}, // only 1 cluster less 100 bytes is needed
	)
	got, err := r.attrExtents(a)
	if err != nil {
		t.Fatal(err)
	}
	want := []Extent{
		{FileOffset: 0, DiskOffset: 8192 + 4*4096, Length: 4 * 4096},
		{FileOffset: 4 * 4096, DiskOffset: 8192 + 20*4096, Length: 4096 - 100},
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	// An empty non-resident file has no extents.
	if got, err := r.attrExtents(nonRes(0)); err != nil || len(got) != 0 {
		t.Fatalf("empty file: %+v, %v", got, err)
	}
	// Trailing sparse allocation past the size is clipped away, not refused.
	got, err = r.attrExtents(nonRes(4096, dataRun{lengthClusters: 1, startCluster: 3}, dataRun{lengthClusters: 9, sparse: true, startCluster: -1}))
	if err != nil || len(got) != 1 {
		t.Fatalf("trailing hole: %+v, %v", got, err)
	}
}

func TestAttrExtentsRefusals(t *testing.T) {
	r := extentsTestVolume()
	run := dataRun{lengthClusters: 2, startCluster: 4}
	cases := []struct {
		name string
		a    *attribute
		want error
	}{
		{"resident", &attribute{typeCode: attrData, residentData: []byte("x"), realSize: 1}, ErrResident},
		{"compressed", &attribute{typeCode: attrData, nonResident: true, flags: attrFlagCompressed, compUnit: 4, realSize: 8, initSize: 8, runs: []dataRun{run}}, ErrCompressed},
		{"encrypted", &attribute{typeCode: attrData, nonResident: true, flags: attrFlagEncrypted, realSize: 8, initSize: 8, runs: []dataRun{run}}, ErrEncrypted},
		{"hole", nonRes(3*4096, dataRun{lengthClusters: 1, startCluster: 4}, dataRun{lengthClusters: 1, sparse: true, startCluster: -1}, dataRun{lengthClusters: 1, startCluster: 9}), ErrSparse},
		{"uninit", &attribute{typeCode: attrData, nonResident: true, realSize: 8192, initSize: 4096, runs: []dataRun{run}}, ErrUninitialized},
		{"short runlist", nonRes(5*4096, run), ErrIncomplete},
		{"gap", &attribute{typeCode: attrData, nonResident: true, realSize: 8192, initSize: 8192, runs: []dataRun{run}, vcnGap: true}, ErrIncomplete},
		{"not from VCN 0", &attribute{typeCode: attrData, nonResident: true, realSize: 8192, initSize: 8192, runs: []dataRun{run}, startVCN: 3}, ErrIncomplete},
	}
	for _, c := range cases {
		if got, err := r.attrExtents(c.a); !errors.Is(err, c.want) || got != nil {
			t.Errorf("%s: got %+v, %v; want %v", c.name, got, err, c.want)
		}
	}
	// Structural lies are refused, never wrapped around.
	for name, a := range map[string]*attribute{
		"past the image": nonRes(4096, dataRun{lengthClusters: 1, startCluster: 500}),
		"forged start":   nonRes(4096, dataRun{lengthClusters: 1, startCluster: 1 << 62}),
		"forged length":  nonRes(4096, dataRun{lengthClusters: 1 << 62, startCluster: 1}),
		"huge size":      nonRes(1<<63, run),
	} {
		if got, err := r.attrExtents(a); err == nil || got != nil {
			t.Errorf("%s: accepted: %+v", name, got)
		}
	}
	// A result larger than the bound is refused.
	runs := make([]dataRun, 0, maxExtents+2)
	for i := 0; i < maxExtents+2; i++ {
		runs = append(runs, dataRun{lengthClusters: 1, startCluster: int64(i%2) * 10}) // never adjacent
	}
	rr := &realNTFS{f: &memDisk{data: make([]byte, 64*4096)}, boot: bootSector{bytesPerSector: 512, sectorsPerCluster: 8, totalSectors: 64 * 8}}
	if _, err := rr.attrExtents(nonRes(uint64(len(runs))*4096, runs...)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("too many extents: %v", err)
	}
	// A run inside the device but past the end of the NTFS volume is refused.
	vol := extentsTestVolume()
	vol.boot.totalSectors = 8 * 10 // 10 clusters
	if _, err := vol.attrExtents(nonRes(4096, dataRun{lengthClusters: 1, startCluster: 9})); err != nil {
		t.Errorf("last cluster of the volume refused: %v", err)
	}
	if got, err := vol.attrExtents(nonRes(4096, dataRun{lengthClusters: 1, startCluster: 10})); err == nil {
		t.Errorf("run past the volume end accepted: %+v", got)
	}
	if got, err := vol.attrExtents(nonRes(8192, dataRun{lengthClusters: 2, startCluster: 9})); err == nil {
		t.Errorf("run straddling the volume end accepted: %+v", got)
	}
	for _, ts := range []uint64{1 << 63, 1 << 61} { // > 2^62; and a product that overflows
		vol.boot.totalSectors = ts
		if _, ok := vol.volumeEnd(); ok {
			t.Errorf("an absurd total-sector count %#x was believed", ts)
		}
	}
	vol.boot.totalSectors = 1 << 20
	vol.partOffset = 1<<63 - 100 // the sum overflows
	if _, ok := vol.volumeEnd(); ok {
		t.Error("an overflowing volume end was believed")
	}
	// An unknown or absurd total-sector count refuses instead of skipping the
	// volume bound.
	for _, ts := range []uint64{0, 1 << 63} {
		vol.boot.totalSectors = ts
		vol.partOffset = 8192
		if got, err := vol.attrExtents(nonRes(4096, dataRun{lengthClusters: 1, startCluster: 3})); err == nil || !strings.Contains(err.Error(), "unusable") {
			t.Errorf("totalSectors=%#x: %+v, %v", ts, got, err)
		}
	}
	// Inside the volume but past the end of the device: still refused.
	vol.boot.totalSectors = 64 * 8
	vol.partOffset = 8192
	if got, err := vol.attrExtents(nonRes(4096, dataRun{lengthClusters: 1, startCluster: 63})); err == nil || !strings.Contains(err.Error(), "past the end of the image") {
		t.Errorf("run past the device: %+v, %v", got, err)
	}
	// A bogus boot sector.
	if _, err := (&realNTFS{f: &memDisk{}}).attrExtents(nonRes(0)); err == nil {
		t.Error("zero cluster size accepted")
	}
	// An overflowing run length is refused even when a later run would do.
	if got, err := r.attrExtents(nonRes(4096, dataRun{lengthClusters: 1 << 62, startCluster: 1}, dataRun{lengthClusters: 1, startCluster: 2})); err == nil {
		t.Errorf("overflowing run skipped: %+v", got)
	}
}

func TestMergeAttributesFlagsAVCNGap(t *testing.T) {
	frag := func(vcn uint64, n int64) attribute {
		return attribute{typeCode: attrData, nonResident: true, startVCN: vcn, realSize: 1, runs: []dataRun{{lengthClusters: n, startCluster: 5}}}
	}
	if m := mergeAttributes([]attribute{frag(0, 4), frag(4, 4)}); len(m) != 1 || m[0].vcnGap {
		t.Fatalf("contiguous fragments flagged: %+v", m)
	}
	if m := mergeAttributes([]attribute{frag(0, 4), frag(9, 4)}); len(m) != 1 || !m[0].vcnGap {
		t.Fatalf("a gap was not flagged: %+v", m)
	}
	if m := mergeAttributes([]attribute{frag(2, 4)}); len(m) != 1 || !m[0].vcnGap {
		t.Fatalf("a missing VCN-0 fragment was not flagged: %+v", m)
	}
}

// FuzzExtents: whatever runlist, sizes and flags a hostile image gives,
// attrExtents answers or refuses; when it answers, the extents are ordered,
// non-empty, cover exactly the size and lie inside the image.
func FuzzExtents(f *testing.F) {
	f.Add(int64(2), int64(4), false, int64(3), int64(9), true, uint64(8192), uint64(8192), uint16(0), uint16(0), int64(0))
	f.Add(int64(1<<62), int64(1<<62), false, int64(-1), int64(1), false, uint64(1<<63), uint64(1), uint16(0x8001), uint16(4), int64(1<<40))
	f.Fuzz(func(t *testing.T, l1, s1 int64, sp1 bool, l2, s2 int64, sp2 bool, size, init uint64, flags, comp uint16, part int64) {
		r := &realNTFS{f: &memDisk{data: make([]byte, 1<<20)}, partOffset: part, boot: bootSector{bytesPerSector: 512, sectorsPerCluster: 8}}
		got, err := r.attrExtents(&attribute{typeCode: attrData, nonResident: true, flags: flags, compUnit: comp, realSize: size, initSize: init,
			runs: []dataRun{{lengthClusters: l1, startCluster: s1, sparse: sp1}, {lengthClusters: l2, startCluster: s2, sparse: sp2}}})
		if err != nil {
			return
		}
		var covered int64
		for _, e := range got {
			if e.Length <= 0 || e.FileOffset != covered || e.DiskOffset < part || e.DiskOffset+e.Length > part+1<<20 {
				t.Fatalf("bad extent %+v after %d bytes", e, covered)
			}
			covered += e.Length
		}
		if covered != int64(size) {
			t.Fatalf("covered %d of %d", covered, size)
		}
	})
}

// ---- reference tool: ntfs-3g (mkntfs, FUSE mount) ----

// ntfs3gRead reads rel through an ntfs-3g read-only mount of img.
func ntfs3gRead(t *testing.T, e ntfs3gEnv, img, rel string) []byte {
	t.Helper()
	mnt := filepath.Join(t.TempDir(), "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	sh(t, e.ntfs3g, "-o", "ro", img, mnt)
	defer func() { _ = exec.Command(e.umount, mnt).Run() }()
	b, err := os.ReadFile(filepath.Join(mnt, rel))
	if err != nil {
		t.Fatalf("ntfs-3g read %s: %v", rel, err)
	}
	return b
}

func readExtents(t *testing.T, img string, ex []Extent) []byte {
	t.Helper()
	f, err := os.Open(img)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []byte
	for _, e := range ex {
		buf := make([]byte, e.Length)
		if _, err := f.ReadAt(buf, e.DiskOffset); err != nil {
			t.Fatalf("read extent %+v: %v", e, err)
		}
		out = append(out, buf...)
	}
	return out
}

func TestInterop_Extents_Gold(t *testing.T) {
	e := requireNtfs3g(t)
	requireHostTool(t, "setfattr", "attr")
	big := offsetPattern(3<<20 + 777)
	var fragA, fragB []byte
	fragC := offsetPattern(200<<10 + 5)
	img := buildNtfs3gImage(t, e, func(mnt string) {
		w := func(name string, b []byte) {
			if err := os.WriteFile(filepath.Join(mnt, name), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		w("big.bin", big)
		w("small.txt", []byte("tiny, resident in the MFT record"))
		// Two files grown alternately, so their clusters interleave.
		fa, _ := os.Create(filepath.Join(mnt, "fa.bin"))
		fb, _ := os.Create(filepath.Join(mnt, "fb.bin"))
		for i := 0; i < 24; i++ {
			chunk := bytes.Repeat([]byte{byte(i + 1)}, 40000)
			fragA = append(fragA, chunk...)
			fragB = append(fragB, chunk[:30000]...)
			if _, err := fa.Write(chunk); err != nil {
				t.Fatal(err)
			}
			_ = fa.Sync()
			if _, err := fb.Write(chunk[:30000]); err != nil {
				t.Fatal(err)
			}
			_ = fb.Sync()
		}
		fa.Close()
		fb.Close()
		// A file with a hole.
		sp, _ := os.Create(filepath.Join(mnt, "sparse.bin"))
		_ = sp.Truncate(1 << 20)
		_, _ = sp.WriteAt(bytes.Repeat([]byte{7}, 8192), 512<<10)
		sp.Close()
		cdir := filepath.Join(mnt, "cdir")
		sh(t, "mkdir", "-p", cdir)
		sh(t, "setfattr", "-h", "-n", "system.ntfs_attrib_be", "-v", "0x00000800", cdir)
		w("cdir/comp.txt", bytes.Repeat([]byte("compressible text. "), 20000))
		// ntfs-3g allocates contiguously even after deletions, so a
		// multi-extent file cannot be forced here; the multi-run mapping is
		// covered by the synthetic-volume tests. This file checks the
		// single-extent case again at an unaligned size.
		w("frag.bin", fragC)
	})

	fs, err := Open(img, 0)
	if err != nil {
		t.Fatal(err)
	}
	m, ok := fs.(ExtentMapper)
	if !ok {
		t.Fatalf("%T is not an ExtentMapper", fs)
	}
	if dirty, err := m.Dirty(); err != nil || dirty {
		t.Fatalf("Dirty on a cleanly unmounted image = %v, %v", dirty, err)
	}
	check := func(path string, want []byte) []Extent {
		t.Helper()
		ex, err := m.Extents(path)
		if err != nil {
			t.Fatalf("Extents(%s): %v", path, err)
		}
		var off int64
		for _, x := range ex {
			if x.FileOffset != off || x.Length <= 0 {
				t.Fatalf("%s: extents not contiguous in the file: %+v", path, ex)
			}
			off += x.Length
		}
		if off != int64(len(want)) {
			t.Fatalf("%s: extents cover %d bytes, want %d", path, off, len(want))
		}
		// The bytes at the extents are what ntfs-3g reads for the file.
		if got := readExtents(t, img, ex); !bytes.Equal(got, want) {
			t.Fatalf("%s: bytes at the extents differ from the file", path)
		}
		if got := ntfs3gRead(t, e, img, path[1:]); !bytes.Equal(got, want) {
			t.Fatalf("%s: ntfs-3g reads other bytes than expected", path)
		}
		return ex
	}
	check("/big.bin", big)
	exA := check("/fa.bin", fragA)
	exB := check("/fb.bin", fragB)
	t.Logf("fa.bin: %d extents, fb.bin: %d extents", len(exA), len(exB))

	if _, err := m.Extents("/small.txt"); !errors.Is(err, ErrResident) {
		t.Errorf("resident: %v", err)
	}
	if _, err := m.Extents("/cdir/comp.txt"); !errors.Is(err, ErrCompressed) {
		t.Errorf("compressed: %v", err)
	}
	if _, err := m.Extents("/sparse.bin"); !errors.Is(err, ErrSparse) && !errors.Is(err, ErrUninitialized) {
		t.Errorf("sparse.bin: %v", err)
	}
	exF := check("/frag.bin", fragC)
	t.Logf("frag.bin: %d extents", len(exF))
	if _, err := m.Extents("/"); err == nil {
		t.Error("a directory was mapped")
	}
	if _, err := m.Extents("/nope"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
	fs.Close()

	// Round trip: overwrite through the extents on the image file, same size.
	repl := bytes.Repeat([]byte("PATCHED!"), len(big)/8+1)[:len(big)]
	w, err := os.OpenFile(img, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	fs2, err := Open(img, 0)
	if err != nil {
		t.Fatal(err)
	}
	ex, err := fs2.(ExtentMapper).Extents("/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range ex {
		if _, err := w.WriteAt(repl[x.FileOffset:x.FileOffset+x.Length], x.DiskOffset); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	fs2.Close()
	if got := ntfs3gRead(t, e, img, "big.bin"); !bytes.Equal(got, repl) {
		t.Fatal("ntfs-3g does not read the patched bytes")
	}
	fs3, err := Open(img, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fs3.Close()
	if got, err := fs3.ReadFile("/big.bin"); err != nil || !bytes.Equal(got, repl) {
		t.Fatalf("this package does not read the patched bytes: %v", err)
	}
	// The neighbours were not touched.
	if got, err := fs3.ReadFile("/fa.bin"); err != nil || !bytes.Equal(got, fragA) {
		t.Fatalf("fa.bin changed: %v", err)
	}
}

// The dirty flag: set it in $VOLUME_INFORMATION of a mkntfs image on disk and
// read it back.
func TestInterop_Dirty_Gold(t *testing.T) {
	e := requireNtfs3g(t)
	img := buildNtfs3gImage(t, e, func(string) {})
	fs, err := Open(img, 0)
	if err != nil {
		t.Fatal(err)
	}
	r := fs.(*realNTFS)
	off, ok := r.mftRecordOffset(3)
	if !ok {
		t.Fatal("no offset for record 3")
	}
	rec := make([]byte, r.boot.mftRecordSize)
	if _, err := r.f.ReadAt(rec, off); err != nil {
		t.Fatal(err)
	}
	pos := int(binary.LittleEndian.Uint16(rec[0x14:]))
	flagAt := -1
	for pos+0x18 <= len(rec) && binary.LittleEndian.Uint32(rec[pos:]) != 0xFFFFFFFF {
		if binary.LittleEndian.Uint32(rec[pos:]) == attrVolumeInformation {
			flagAt = pos + int(binary.LittleEndian.Uint16(rec[pos+0x14:])) + 10
			break
		}
		l := int(binary.LittleEndian.Uint32(rec[pos+4:]))
		if l <= 0 {
			break
		}
		pos += l
	}
	if flagAt < 0 || flagAt+2 > 510 { // inside the first sector, clear of the fixup word
		t.Fatalf("cannot place the flags word (%d)", flagAt)
	}
	fs.Close()
	w, err := os.OpenFile(img, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteAt([]byte{byte(VolumeFlagDirty), 0}, off+int64(flagAt)); err != nil {
		t.Fatal(err)
	}
	w.Close()
	fs, err = Open(img, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	m := fs.(ExtentMapper)
	if fl, err := m.VolumeFlags(); err != nil || fl&VolumeFlagDirty == 0 {
		t.Fatalf("VolumeFlags = %#x, %v", fl, err)
	}
	if d, err := m.Dirty(); err != nil || !d {
		t.Fatalf("Dirty = %v, %v", d, err)
	}
}

// synthImage returns the synthetic test image, with record 3 ($Volume)
// replaced by one holding the given $VOLUME_INFORMATION content (nil keeps the
// original record, which has none).
func synthImage(t *testing.T, volInfo []byte) *realNTFS {
	t.Helper()
	img := buildSeedImage(t)
	if volInfo != nil {
		var ab attrBuilder
		ab.addResident(attrStandardInformation, "", stdInfo())
		ab.addResident(attrVolumeInformation, "", volInfo)
		off := int64(tMFTCluster)*tClusterSize + int64(tRecVolume)*tMFTRecordSize
		copy(img[off:], buildFileRecord(false, ab.finish()))
	}
	r, err := openRealNTFS(nopReaderAt(img), 0)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestExtentsOnSyntheticImage(t *testing.T) {
	r := synthImage(t, nil)
	if _, err := r.Extents("/hello.txt"); !errors.Is(err, ErrResident) {
		t.Errorf("hello.txt: %v", err)
	}
	// The metadata files (records < 16) are refused whatever their attributes.
	fr := &fileRecord{flags: fileRecordInUse, attrs: []attribute{*nonRes(4096, dataRun{lengthClusters: 1, startCluster: 1})}}
	for _, rec := range []uint64{0, 2, 6, 15} {
		if _, err := r.recordExtents(rec, fr, "/$x"); !errors.Is(err, ErrSystemFile) {
			t.Errorf("record %d: want ErrSystemFile, got %v", rec, err)
		}
	}
	if _, err := r.recordExtents(16, fr, "/x"); errors.Is(err, ErrSystemFile) {
		t.Errorf("record 16 refused as a system file")
	}
	ext := *fr
	ext.baseRecord = 6 // an extension record of $Bitmap
	if got, err := r.recordExtents(40, &ext, "/x"); err == nil || !strings.Contains(err.Error(), "extension record") {
		t.Errorf("extension record mapped: %+v, %v", got, err)
	}
	del := *fr
	del.flags = 0
	if got, err := r.recordExtents(40, &del, "/x"); err == nil || !strings.Contains(err.Error(), "not in use") {
		t.Errorf("deleted record mapped: %+v, %v", got, err)
	}
	if _, err := r.Extents("/no/such/file"); err == nil || errors.Is(err, ErrSystemFile) || !strings.Contains(err.Error(), "not found") {
		t.Error("a missing path was mapped")
	}
	if _, err := r.Extents("/dir"); err == nil || !strings.Contains(err.Error(), "is a directory") {
		t.Errorf("a directory: %v", err)
	}
	// big.bin is resident or not depending on the builder; either way it is
	// answered, never mapped wrongly: when mapped, the bytes at the extents
	// are the file's bytes.
	want, err := r.ReadFile("/dir/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	ex, err := r.Extents("/dir/big.bin")
	if err != nil {
		t.Fatalf("big.bin: %v", err)
	}
	var got []byte
	for _, e := range ex {
		b := make([]byte, e.Length)
		if _, err := r.f.ReadAt(b, e.DiskOffset); err != nil {
			t.Fatal(err)
		}
		got = append(got, b...)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("extent bytes differ from ReadFile")
	}
}

func TestVolumeFlagsOnSyntheticImage(t *testing.T) {
	if _, err := synthImage(t, nil).VolumeFlags(); err == nil {
		t.Error("a $Volume without $VOLUME_INFORMATION was read")
	}
	if _, err := synthImage(t, nil).Dirty(); err == nil {
		t.Error("Dirty: no error without $VOLUME_INFORMATION")
	}
	if _, err := synthImage(t, make([]byte, 8)).VolumeFlags(); err == nil {
		t.Error("a short $VOLUME_INFORMATION was read")
	}
	info := make([]byte, 12)
	binary.LittleEndian.PutUint16(info[10:], VolumeFlagDirty|VolumeFlagResizeLogFile)
	r := synthImage(t, info)
	if f, err := r.VolumeFlags(); err != nil || f != VolumeFlagDirty|VolumeFlagResizeLogFile {
		t.Errorf("flags %#x, %v", f, err)
	}
	if d, err := r.Dirty(); err != nil || !d {
		t.Errorf("dirty: %v, %v", d, err)
	}
	binary.LittleEndian.PutUint16(info[10:], VolumeFlagResizeLogFile)
	if d, err := synthImage(t, info).Dirty(); err != nil || d {
		t.Errorf("clean volume read as dirty: %v, %v", d, err)
	}
	// An unreadable record 3 is an error, not a zero.
	img := buildSeedImage(t)
	off := int64(tMFTCluster)*tClusterSize + int64(tRecVolume)*tMFTRecordSize
	copy(img[off:], make([]byte, 8))
	bad, err := openRealNTFS(nopReaderAt(img), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.VolumeFlags(); err == nil {
		t.Error("a corrupt record 3 was read")
	}
}

// dirImage rewrites the directory records of the synthetic image so that each
// lists the given children, and returns the image.
func dirImage(t *testing.T, root, dir []indexEntry) []byte {
	t.Helper()
	img := buildSeedImage(t)
	putDir(img, tRecRoot, tRecRoot, ".", root)
	putDir(img, tRecDir, tRecRoot, "dir", dir)
	return img
}

// putDir writes record rec as a directory called name under record parent.
func putDir(img []byte, rec int, parent uint64, name string, kids []indexEntry) {
	var ab attrBuilder
	ab.addResident(attrStandardInformation, "", stdInfo())
	ab.addResident(attrFileName, "", fileNameAttrBody(parent, name, true))
	ab.addResident(attrIndexRoot, "$I30", indexRootBody(kids))
	off := int64(tMFTCluster)*tClusterSize + int64(rec)*tMFTRecordSize
	copy(img[off:], buildFileRecord(true, ab.finish()))
}

// setParent rewrites the parent reference (record number and sequence in the
// top 16 bits) of the first resident $FILE_NAME of record rec.
func setParent(t *testing.T, img []byte, rec int, parentRef uint64) {
	t.Helper()
	base := int64(tMFTCluster)*tClusterSize + int64(rec)*tMFTRecordSize
	off := base + int64(binary.LittleEndian.Uint16(img[base+0x14:]))
	for {
		typ := binary.LittleEndian.Uint32(img[off:])
		if typ == attrFileName {
			content := off + int64(binary.LittleEndian.Uint16(img[off+0x14:]))
			binary.LittleEndian.PutUint64(img[content:], parentRef)
			return
		}
		ln := int64(binary.LittleEndian.Uint32(img[off+4:]))
		if typ == 0xFFFFFFFF || ln == 0 {
			t.Fatalf("record %d has no $FILE_NAME", rec)
		}
		off += ln
	}
}

func setRecordSeq(img []byte, rec int, seq uint16) {
	off := int64(tMFTCluster)*tClusterSize + int64(rec)*tMFTRecordSize
	binary.LittleEndian.PutUint16(img[off+0x10:], seq)
}

func openImage(t *testing.T, img []byte) *realNTFS {
	t.Helper()
	r, err := openRealNTFS(nopReaderAt(img), 0)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A directory entry whose sequence number differs from its record's names a
// record that was freed and reused: mapping it would hand a WRITING caller
// another file's clusters. Every component of the path is checked.
func TestExtentsRefuseAStaleReference(t *testing.T) {
	root := []indexEntry{{mftRef: tRecHello, name: "hello.txt"}, {mftRef: tRecDir, seq: 3, name: "dir", isDir: true}}
	dir := []indexEntry{{mftRef: tRecBig, seq: 9, name: "big.bin"}}

	good := dirImage(t, root, dir)
	setRecordSeq(good, tRecDir, 3)
	setRecordSeq(good, tRecBig, 9)
	setParent(t, good, tRecDir, tRecRoot)
	setParent(t, good, tRecBig, uint64(3)<<48|tRecDir)
	if ex, err := openImage(t, good).Extents("/dir/big.bin"); err != nil || len(ex) == 0 {
		t.Fatalf("matching sequence numbers: %v, %v", ex, err)
	}

	for name, mut := range map[string]func([]byte){
		"file reused": func(img []byte) { setRecordSeq(img, tRecBig, 10) },
		"dir reused":  func(img []byte) { setRecordSeq(img, tRecDir, 4) },
	} {
		img := dirImage(t, root, dir)
		setRecordSeq(img, tRecDir, 3)
		setRecordSeq(img, tRecBig, 9)
		setParent(t, img, tRecBig, uint64(3)<<48|tRecDir)
		mut(img)
		r := openImage(t, img)
		ex, err := r.Extents("/dir/big.bin")
		if !errors.Is(err, ErrStaleReference) {
			t.Errorf("%s: want ErrStaleReference, got %v", name, err)
		}
		if ex != nil {
			t.Errorf("%s: extents returned with the refusal: %+v", name, ex)
		}
		// Reading is unaffected: only the writing-oriented API is strict.
		if _, err := r.ReadFile("/dir/big.bin"); err != nil {
			t.Errorf("%s: ReadFile: %v", name, err)
		}
	}
}

// Children of $Extend (record 11) are metadata whatever their own record
// number; Extents refuses the path while ReadFile still serves it.
func TestExtentsRefuseExtendChildren(t *testing.T) {
	root := []indexEntry{{mftRef: 11, name: "$Extend", isDir: true}}
	dir := []indexEntry{{mftRef: tRecBig, name: "big.bin"}}
	img := dirImage(t, root, dir)
	// Record 11 is the directory $Extend listing big.bin.
	putDir(img, 11, tRecRoot, "$Extend", dir)
	r := openImage(t, img)
	ex, err := r.Extents("/$Extend/big.bin")
	if !errors.Is(err, ErrSystemFile) || ex != nil {
		t.Errorf("want ErrSystemFile and no extents, got %+v, %v", ex, err)
	}
	if _, err := r.ReadFile("/$Extend/big.bin"); err != nil {
		t.Errorf("ReadFile through $Extend: %v", err)
	}
	if _, err := r.Extents("/$Extend"); !errors.Is(err, ErrSystemFile) {
		t.Errorf("$Extend itself: %v", err)
	}
}

// An extension record reached through $ATTRIBUTE_LIST must be in use, carry the
// sequence the list recorded, and point back at its base by number AND
// sequence; a freed extension record still naming its old base would splice
// stale runs into a file a caller writes to.
func TestExtentsRefuseAStaleExtensionRecord(t *testing.T) {
	// Distinct nonzero sequences, so that swapping the base's sequence for the
	// extension's (or the reverse) in a comparison is visible.
	const baseSeq, extSeq = 3, 5
	build := func(t *testing.T, listSeq, baseListSeq uint64, mut func(rec25 []byte)) ExtentMapper {
		t.Helper()
		frag0 := bytes.Repeat([]byte{0xA1}, tClusterSize)
		frag1 := bytes.Repeat([]byte{0xB2}, tClusterSize)
		total := uint64(2 * tClusterSize)
		ent := attrListEntryBytes(attrData, "", 1, 25, 3)
		binary.LittleEndian.PutUint64(ent[0x10:], 25|listSeq<<48)
		var list bytes.Buffer
		for i, typ := range []uint32{attrStandardInformation, attrFileName} {
			e := attrListEntryBytes(typ, "", 0, 24, uint16(i))
			binary.LittleEndian.PutUint64(e[0x10:], 24|baseListSeq<<48)
			list.Write(e)
		}
		own := attrListEntryBytes(attrData, "", 0, 24, 2)
		binary.LittleEndian.PutUint64(own[0x10:], 24|baseListSeq<<48)
		list.Write(own)
		list.Write(ent)
		var base attrBuilder
		base.addResident(attrStandardInformation, "", stdInfo())
		base.addResident(attrFileName, "", fileNameAttrBody(tRecRoot, "split.bin", false))
		base.addResident(attrAttributeList, "", list.Bytes())
		base.addNonResidentEx(attrData, "", total, encodeRunlist([]trun{{length: 1, lcn: 150}}), 0, 0, 0)
		var ext attrBuilder
		ext.addNonResidentEx(attrData, "", total, encodeRunlist([]trun{{length: 1, lcn: 151}}), 0, 0, 1)
		rec25 := buildFileRecord(false, ext.finish())
		binary.LittleEndian.PutUint16(rec25[0x10:], extSeq)
		binary.LittleEndian.PutUint64(rec25[0x20:], 24|uint64(baseSeq)<<48)
		mut(rec25)
		rec24 := buildFileRecord(false, base.finish())
		binary.LittleEndian.PutUint16(rec24[0x10:], baseSeq)
		img := assemble(t, 256,
			map[int][]byte{24: rec24, 25: rec25},
			[]indexEntry{{mftRef: 24, seq: baseSeq, name: "split.bin"}},
			map[int64][]byte{150: frag0, 151: frag1})
		fs, err := Open(img, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { fs.Close() })
		rn := fs.(*realNTFS)
		rn.boot.totalSectors = 1 << 20 // the fixture's boot sector leaves it zero
		return rn
	}
	none := func([]byte) {}
	if ex, err := build(t, extSeq, baseSeq, none).Extents("/split.bin"); err != nil || len(ex) != 1 || ex[0].Length != 2*tClusterSize {
		t.Fatalf("consistent extension record: %+v, %v", ex, err)
	}
	for name, c := range map[string]struct {
		listSeq, baseListSeq uint64
		mut                  func([]byte)
	}{
		"freed":                 {extSeq, baseSeq, func(b []byte) { binary.LittleEndian.PutUint16(b[0x16:], 0) }},
		"reused (record)":       {extSeq, baseSeq, func(b []byte) { binary.LittleEndian.PutUint16(b[0x10:], 9) }},
		"stale list entry":      {7, baseSeq, none},
		"stale base list entry": {extSeq, 7, none},
		"base seq mismatch":     {extSeq, baseSeq, func(b []byte) { binary.LittleEndian.PutUint64(b[0x20:], 24|uint64(9)<<48) }},
		"base ref no sequence":  {extSeq, baseSeq, func(b []byte) { binary.LittleEndian.PutUint64(b[0x20:], 24) }},
	} {
		ex, err := build(t, c.listSeq, c.baseListSeq, c.mut).Extents("/split.bin")
		if !errors.Is(err, ErrStaleReference) || ex != nil {
			t.Errorf("%s: want ErrStaleReference and no extents, got %+v, %v", name, ex, err)
		}
	}
}

// An entry the record does not confirm is refused: the record's own $FILE_NAME
// must name the directory just walked and the entry's name. This is what an
// entry left in a freed index block looks like after the file was renamed or
// moved, and what a user directory naming a metadata record looks like (the
// parent is $Extend). The refusal returns no extents; ReadFile is unaffected.
func TestExtentsRefuseAnEntryTheRecordDoesNotConfirm(t *testing.T) {
	root := []indexEntry{{mftRef: tRecDir, name: "dir", isDir: true}}
	for name, c := range map[string]struct {
		entry  string
		parent uint64
	}{
		"renamed since":     {"old.bin", tRecDir},
		"moved elsewhere":   {"big.bin", tRecRoot},
		"parent is $Extend": {"big.bin", 11},
		"parent reused":     {"big.bin", uint64(1)<<48 | tRecDir},
	} {
		img := dirImage(t, root, []indexEntry{{mftRef: tRecBig, name: c.entry}})
		setParent(t, img, tRecBig, c.parent)
		r := openImage(t, img)
		ex, err := r.Extents("/dir/" + c.entry)
		if !errors.Is(err, ErrStaleReference) || ex != nil {
			t.Errorf("%s: want ErrStaleReference and no extents, got %+v, %v", name, ex, err)
		}
		if _, err := r.ReadFile("/dir/" + c.entry); err != nil {
			t.Errorf("%s: ReadFile: %v", name, err)
		}
	}
}
