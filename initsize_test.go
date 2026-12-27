package filesystem_ntfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"

	filesystem "github.com/go-filesystems/interface"
)

// staleVolume is an image of n 4 KiB clusters whose every byte is 0xEE: what a
// read must never return is what the clusters held before.
func staleVolume(n int) (*realNTFS, []byte) {
	disk := bytes.Repeat([]byte{0xEE}, n*4096)
	return &realNTFS{f: &memDisk{data: disk}, boot: bootSector{bytesPerSector: 512, sectorsPerCluster: 8}}, disk
}

// readBothWays reads the attribute whole (ReadFile's path) and by range
// (OpenFile's path) and requires want of both.
func readBothWays(t *testing.T, r *realNTFS, a *attribute, want []byte, offs ...int64) {
	t.Helper()
	got, err := r.readAttrData(a)
	if err != nil {
		t.Fatalf("readAttrData: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("readAttrData: wrong bytes (%d, want %d)", len(got), len(want))
	}
	f, err := r.openAttr(a)
	if err != nil {
		t.Fatalf("openAttr: %v", err)
	}
	whole := bytes.Repeat([]byte{1}, len(want))
	if n, err := f.ReadAt(whole, 0); n != len(want) || err != nil || !bytes.Equal(whole, want) {
		t.Errorf("ReadAt of the whole stream = %d, %v; equal %v", n, err, bytes.Equal(whole, want))
	}
	checkRanges(t, f, want, offs...)
}

// The bytes from the initialized size to the data size read as zeros, whatever
// the clusters hold; the boundary falls inside a cluster, on one, and at 0.
func TestReadsZeroPastTheInitializedSize(t *testing.T) {
	const size = 5*4096 - 100
	for _, init := range []int{0, 1, 4096, 6000, 3 * 4096, size - 1, size} {
		r, disk := staleVolume(32)
		data := offsetPattern(size)
		copy(disk[4*4096:], data[:min(init, 2*4096)])
		if init > 2*4096 {
			copy(disk[20*4096:], data[2*4096:init])
		}
		want := make([]byte, size)
		copy(want, data[:init])
		a := &attribute{typeCode: attrData, nonResident: true, realSize: size, initSize: uint64(init),
			runs: []dataRun{{lengthClusters: 2, startCluster: 4}, {lengthClusters: 3, startCluster: 20}}}
		readBothWays(t, r, a, want, 0, 100, 4096, 5000, 2*4096, 3*4096-1, size-10)
	}
	// An initialized size above the data size bounds nothing.
	r, _ := staleVolume(8)
	a := nonRes(4096, dataRun{lengthClusters: 1, startCluster: 3})
	a.initSize = math.MaxUint64
	readBothWays(t, r, a, bytes.Repeat([]byte{0xEE}, 4096), 0, 7)
}

// The clusters past the initialized size are not read, and yet must exist: a
// runlist that leaves the image is refused as a whole by ReadFile.
func TestInitializedSizeDoesNotExcuseAForgedRun(t *testing.T) {
	r, _ := staleVolume(8)
	for _, flags := range []uint16{0, attrFlagCompressed} {
		a := nonRes(20*4096, dataRun{lengthClusters: 4, startCluster: 1}, dataRun{lengthClusters: 16, startCluster: 1 << 40})
		a.flags, a.initSize = flags, 100
		if flags != 0 {
			a.compUnit = 4
		}
		if _, err := r.readAttrData(a); err == nil {
			t.Errorf("flags %#x: a run past the image was read", flags)
		}
		// By range, a plain stream does not look at those clusters; a compressed
		// one checks its whole runlist before the first read, wherever that is.
		f, err := r.openAttr(a)
		if err != nil {
			t.Fatalf("flags %#x: openAttr: %v", flags, err)
		}
		for _, off := range []int64{0, 200, 10 * 4096} {
			p := bytes.Repeat([]byte{1}, 10)
			n, err := f.ReadAt(p, off)
			if flags != 0 {
				if n != 0 || err == nil {
					t.Errorf("compressed: ReadAt(%d) = %d, %v; want a refusal", off, n, err)
				}
				continue
			}
			want := make([]byte, 10)
			if off == 0 { // initialized: what the clusters hold
				want = bytes.Repeat([]byte{0xEE}, 10)
			}
			if n != 10 || err != nil || !bytes.Equal(p, want) {
				t.Errorf("plain: ReadAt(%d) = %d, %v, %x; want %x", off, n, err, p, want)
			}
		}
	}
}

// A compressed stream: the units past the initialized size hold stale bytes that
// do not decode, and the unit the boundary cuts is decoded, then cut.
func TestCompressedReadsZeroPastTheInitializedSize(t *testing.T) {
	const unit = 16 * 4096
	const size = 3*unit - 50
	bad := []byte{0x03, 0x80, 0x01, 0x00, 0x00} // an LZNT1 chunk that does not decode
	first := bytes.Repeat([]byte("ABCD"), unit/4)
	comp := append(lznt1CompressForTest(first), 0, 0) // a zero header ends the stream
	if len(comp) > 4096 {
		t.Fatalf("the unit compressed to %d bytes", len(comp))
	}
	for _, init := range []int{0, 1, 5000, unit - 1, unit, unit + 9000, 2 * unit} {
		r, disk := staleVolume(64)
		want := make([]byte, size)
		if init == 0 {
			copy(disk[4096:], bad)
		} else {
			copy(disk[4096:], comp)
			copy(want, first[:min(init, unit)])
		}
		second := offsetPattern(unit)
		runs := []dataRun{{lengthClusters: 1, startCluster: 1}, {lengthClusters: 15, sparse: true, startCluster: -1}}
		if init > unit { // stored verbatim
			copy(disk[10*4096:], second)
			copy(want[unit:], second[:init-unit])
			runs = append(runs, dataRun{lengthClusters: 16, startCluster: 10})
		} else {
			copy(disk[10*4096:], bad)
			runs = append(runs, dataRun{lengthClusters: 1, startCluster: 10}, dataRun{lengthClusters: 15, sparse: true, startCluster: -1})
		}
		copy(disk[40*4096:], bad)
		runs = append(runs, dataRun{lengthClusters: 1, startCluster: 40}, dataRun{lengthClusters: 15, sparse: true, startCluster: -1})
		a := &attribute{typeCode: attrData, nonResident: true, flags: attrFlagCompressed, compUnit: 4,
			realSize: size, initSize: uint64(init), runs: runs}
		readBothWays(t, r, a, want, 0, 4999, unit-10, unit+8990, 2*unit-4096, 2*unit, size-10)
	}
}

// One run can carry several units: it is cut at the last unit kept.
func TestCompressedRunCutAtTheInitializedSize(t *testing.T) {
	const unit = 16 * 4096
	r, disk := staleVolume(64)
	want := make([]byte, 3*unit)
	copy(want, offsetPattern(unit+7))
	copy(disk[4096:], offsetPattern(2*unit))
	a := nonRes(3*unit, dataRun{lengthClusters: 48, startCluster: 1})
	a.flags, a.compUnit, a.initSize = attrFlagCompressed, 4, unit+7
	readBothWays(t, r, a, want, 0, unit, unit+4096, 2*unit-1, 3*unit-10)
}

// A failure to read a compressed stream cut by its initialized size is an error,
// never an empty or a zero-filled success.
func TestCompressedInitReportsReadFailures(t *testing.T) {
	const unit = 16 * 4096
	r, disk := staleVolume(64)
	copy(disk[40*4096:], []byte{0x03, 0x80, 0x01, 0x00, 0x00}) // an LZNT1 chunk that does not decode
	hole := dataRun{lengthClusters: 15, sparse: true, startCluster: -1}
	for name, runs := range map[string][]dataRun{
		"a unit never decoded lies past the image": {{lengthClusters: 16, startCluster: 1}, {lengthClusters: 16, startCluster: 1 << 40}},
		"the unit to decode is corrupt":            {{lengthClusters: 1, startCluster: 40}, hole, {lengthClusters: 1, startCluster: 2}, hole},
	} {
		a := nonRes(2*unit, runs...)
		a.flags, a.compUnit, a.initSize = attrFlagCompressed, 4, 100
		if b, err := r.readAttrData(a); err == nil || b != nil {
			t.Errorf("%s: %d bytes, %v; want an error alone", name, len(b), err)
		}
	}
}

// withoutCrash turns a crash of fn into a failure that names what crashed.
func withoutCrash(t *testing.T, name string, fn func()) {
	t.Helper()
	defer func() {
		if v := recover(); v != nil {
			t.Fatalf("%s crashed: %v", name, v)
		}
	}()
	fn()
}

func TestInitClustersAndHoleAfter(t *testing.T) {
	r, _ := staleVolume(1)
	big := &realNTFS{boot: bootSector{bytesPerSector: 512, sectorsPerCluster: 0}}
	huge := &realNTFS{boot: bootSector{bytesPerSector: 1 << 20, sectorsPerCluster: 1 << 20}}
	tiny := &realNTFS{boot: bootSector{bytesPerSector: 1, sectorsPerCluster: 1}}
	for _, c := range []struct {
		name string
		r    *realNTFS
		a    attribute
		want int64
	}{
		{"nothing", r, attribute{compUnit: 4}, 0},
		{"one byte", r, attribute{compUnit: 4, initSize: 1}, 16},
		{"a whole unit", r, attribute{compUnit: 4, initSize: 65536}, 16},
		{"one more", r, attribute{compUnit: 4, initSize: 65537}, 32},
		{"exponent 31", r, attribute{compUnit: 31, initSize: 1}, math.MaxInt64},
		{"exponent 30", r, attribute{compUnit: 30, initSize: 1}, 1 << 30},
		{"size past int64", r, attribute{compUnit: 4, initSize: 1 << 63}, math.MaxInt64},
		{"no cluster size", big, attribute{compUnit: 4, initSize: 1}, math.MaxInt64},
		{"unit past int64", huge, attribute{compUnit: 30, initSize: 1}, math.MaxInt64},
		{"last unit past int64", tiny, attribute{compUnit: 4, initSize: math.MaxInt64}, math.MaxInt64},
	} {
		withoutCrash(t, c.name, func() {
			if got := c.r.initClusters(&c.a); got != c.want {
				t.Errorf("%s: %d, want %d", c.name, got, c.want)
			}
		})
	}
	runs := []dataRun{{lengthClusters: 3, startCluster: 7}, {lengthClusters: 2, sparse: true, startCluster: -1}, {lengthClusters: 4, startCluster: 20}}
	hole := func(n int64) dataRun { return dataRun{lengthClusters: n, sparse: true, startCluster: -1} }
	for keep, want := range map[int64][]dataRun{
		0:             {hole(3), hole(2), hole(4)},
		2:             {{lengthClusters: 2, startCluster: 7}, hole(1), hole(2), hole(4)},
		3:             {runs[0], hole(2), hole(4)},
		6:             {runs[0], hole(2), {lengthClusters: 1, startCluster: 20}, hole(3)},
		math.MaxInt64: runs,
	} {
		got := holeAfter(runs, keep)
		if len(got) != len(want) {
			t.Errorf("keep %d: %+v, want %+v", keep, got, want)
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("keep %d: %+v, want %+v", keep, got, want)
				break
			}
		}
	}
}

// An INDX block past the initialized size of $INDEX_ALLOCATION is a stale one of
// some other directory: it is not walked.
func TestStaleIndexBlockPastTheInitializedSizeIsSkipped(t *testing.T) {
	r, disk := staleVolume(8)
	r.boot.indexRecordSize = 4096
	copy(disk[2*4096:], "INDX") // its fixup and entries are 0xEE garbage: walking it fails
	root := make([]byte, 0x30)
	binary.LittleEndian.PutUint32(root[0x10:], 0x10) // first entry
	binary.LittleEndian.PutUint32(root[0x14:], 0x20) // used
	binary.LittleEndian.PutUint16(root[0x28:], 0x10) // the end entry
	binary.LittleEndian.PutUint32(root[0x2C:], 2)
	alloc := attribute{typeCode: attrIndexAllocation, nonResident: true, realSize: 4096,
		runs: []dataRun{{lengthClusters: 1, startCluster: 2}}}
	fr := &fileRecord{attrs: []attribute{{typeCode: attrIndexRoot, residentData: root}, alloc}}
	if got, err := r.listDirRecord(fr); err != nil || len(got) != 0 {
		t.Errorf("listDirRecord = %+v, %v; want nothing", got, err)
	}
	fr.attrs[1].initSize = 4096 // the control: the same block, initialized, is walked
	if _, err := r.listDirRecord(fr); err == nil {
		t.Error("the garbage block was accepted once initialized: the test proves nothing")
	}
}

// $ATTRIBUTE_LIST fragments: only the VCN 0 record carries the sizes.
func TestMergedFragmentsKeepTheFirstInitializedSize(t *testing.T) {
	r, _ := staleVolume(16)
	first := attribute{typeCode: attrData, nonResident: true, realSize: 2 * 4096, initSize: 4096, lastVCN: 0,
		runs: []dataRun{{lengthClusters: 1, startCluster: 2}}}
	second := attribute{typeCode: attrData, nonResident: true, startVCN: 1, lastVCN: 1,
		runs: []dataRun{{lengthClusters: 1, startCluster: 9}}}
	for _, order := range [][]attribute{{first, second}, {second, first}} {
		m := mergeAttributes(order)
		if len(m) != 1 || m[0].initSize != 4096 {
			t.Fatalf("merged: %+v", m)
		}
		want := make([]byte, 2*4096)
		copy(want, bytes.Repeat([]byte{0xEE}, 4096))
		readBothWays(t, r, &m[0], want, 0, 4096)
	}
}

// InitializedExtents maps what Extents refuses with ErrUninitialized, says where
// the zeros start, and refuses everything else Extents refuses.
func TestInitializedExtentsOfAMissingPath(t *testing.T) {
	r := openImage(t, buildSeedImage(t))
	withoutCrash(t, "a missing path", func() {
		ex, n, err := r.InitializedExtents("/no/such/file")
		if !errors.Is(err, os.ErrNotExist) || ex != nil || n != 0 {
			t.Errorf("a missing path: %+v, %d, %v", ex, n, err)
		}
	})
}

func TestInitializedExtents(t *testing.T) {
	r := extentsTestVolume()
	run := []dataRun{{lengthClusters: 2, startCluster: 4}, {lengthClusters: 2, startCluster: 20}}
	rec := func(a *attribute) *fileRecord {
		return &fileRecord{flags: fileRecordInUse, attrs: []attribute{{typeCode: attrData, name: "ads"}, *a}}
	}
	want := []Extent{{0, 8192 + 4*4096, 8192}, {8192, 8192 + 20*4096, 4000}}
	for _, c := range []struct {
		init uint64
		want int64
	}{{0, 0}, {5000, 5000}, {12192, 12192}, {math.MaxUint64, 12192}} {
		a := nonRes(12192, run...)
		a.initSize = c.init
		fr := rec(a)
		got, n, err := r.initializedExtents(20, fr, "/f")
		if err != nil || n != c.want || len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Errorf("init %d: %+v, %d, %v", c.init, got, n, err)
		}
		if fr.attrs[1].initSize != c.init {
			t.Errorf("init %d: the caller's record was changed to %d", c.init, fr.attrs[1].initSize)
		}
		if _, err := r.recordExtents(20, fr, "/f"); errors.Is(err, ErrUninitialized) != (c.init < 12192) {
			t.Errorf("init %d: Extents = %v", c.init, err)
		}
	}
	// Every other refusal of Extents stands, whatever the initialized size.
	hole := nonRes(8192, dataRun{lengthClusters: 1, startCluster: 4}, dataRun{lengthClusters: 1, sparse: true, startCluster: -1})
	hole.initSize = 10
	comp := nonRes(8192, run...)
	comp.flags, comp.compUnit, comp.initSize = attrFlagCompressed, 4, 10
	enc := nonRes(8192, run...)
	enc.flags, enc.initSize = attrFlagEncrypted, 10
	short := nonRes(9*4096, run...)
	short.initSize = 10
	for name, c := range map[string]struct {
		rec  uint64
		a    *attribute
		want error
	}{
		"system file": {3, nonRes(8192, run...), ErrSystemFile},
		"resident":    {20, &attribute{typeCode: attrData, residentData: []byte("x")}, ErrResident},
		"hole":        {20, hole, ErrSparse},
		"compressed":  {20, comp, ErrCompressed},
		"encrypted":   {20, enc, ErrEncrypted},
		"short":       {20, short, ErrIncomplete},
	} {
		if got, n, err := r.initializedExtents(c.rec, rec(c.a), "/f"); !errors.Is(err, c.want) || got != nil || n != 0 {
			t.Errorf("%s: %+v, %d, %v; want %v", name, got, n, err, c.want)
		}
	}
	huge := nonRes(math.MaxUint64, run...)
	huge.initSize = math.MaxUint64 - 1
	if _, n, err := r.initializedExtents(20, rec(huge), "/f"); err == nil || n != 0 {
		t.Errorf("a size past 2^62: %d, %v", n, err)
	}
	if _, _, err := r.initializedExtents(20, &fileRecord{flags: fileRecordInUse}, "/f"); err == nil {
		t.Error("a file without $DATA was mapped")
	}
}

// lowerInitSize rewrites, in the image, the initialized size of path's unnamed
// $DATA, leaving the clusters as they are.
func lowerInitSize(t *testing.T, img, path string, init uint64) {
	t.Helper()
	fs, err := Open(img, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	r := fs.(*realNTFS)
	rec, _, err := r.resolve(path, true)
	if err != nil {
		t.Fatal(err)
	}
	off, ok := r.mftRecordOffset(rec)
	if !ok {
		t.Fatalf("no offset for record %d", rec)
	}
	f, err := os.OpenFile(img, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b := make([]byte, 1024)
	if _, err := f.ReadAt(b, off); err != nil {
		t.Fatal(err)
	}
	for p := int(binary.LittleEndian.Uint16(b[0x14:])); p+0x40 <= len(b); p += int(binary.LittleEndian.Uint32(b[p+4:])) {
		if typ := binary.LittleEndian.Uint32(b[p:]); typ > attrData || binary.LittleEndian.Uint32(b[p+4:]) == 0 {
			break
		} else if typ != attrData || b[p+8] == 0 || b[p+9] != 0 {
			continue
		}
		// Six bytes: the last two may be a sector's fixup slot, and are zero.
		v := binary.LittleEndian.AppendUint64(nil, init)[:6]
		if _, err := f.WriteAt(v, off+int64(p)+0x38); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatalf("%s: no non-resident $DATA in record %d", path, rec)
}

// ntfs-3g is the reference for what a file reads as past its initialized size.
func TestInterop_InitializedSize_Gold(t *testing.T) {
	e := requireNtfs3g(t)
	requireHostTool(t, "setfattr", "attr")
	plain := offsetPattern(300<<10 + 77)
	comp := bytes.Repeat([]byte("compressible text. "), 20000)
	img := buildNtfs3gImage(t, e, func(mnt string) {
		cdir := filepath.Join(mnt, "cdir")
		sh(t, "mkdir", "-p", cdir)
		sh(t, "setfattr", "-h", "-n", "system.ntfs_attrib_be", "-v", "0x00000800", cdir)
		for name, b := range map[string][]byte{"plain.bin": plain, "cdir/comp.txt": comp} {
			if err := os.WriteFile(filepath.Join(mnt, name), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	})
	for _, c := range []struct {
		path string
		data []byte
		init int
	}{
		{"/plain.bin", plain, 200<<10 + 5}, {"/plain.bin", plain, 128 << 10}, {"/plain.bin", plain, 0},
		{"/cdir/comp.txt", comp, 70000}, {"/cdir/comp.txt", comp, 128 << 10}, {"/cdir/comp.txt", comp, 0},
	} {
		lowerInitSize(t, img, c.path, uint64(c.init))
		want := make([]byte, len(c.data))
		copy(want, c.data[:c.init])
		if ref := ntfs3gRead(t, e, img, c.path[1:]); !bytes.Equal(ref, want) {
			t.Errorf("%s at %d: ntfs-3g does not read zeros past the initialized size", c.path, c.init)
		}
		fs, err := Open(img, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := fs.ReadFile(c.path); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s at %d: ReadFile differs from the reference (%v)", c.path, c.init, err)
		}
		f, err := fs.(filesystem.Opener).OpenFile(c.path)
		if err != nil {
			t.Fatal(err)
		}
		checkRanges(t, f, want, 0, 65536, 70000-10, 128<<10, 200<<10)
		f.Close()
		if c.path == "/plain.bin" {
			ex, n, err := fs.(InitializedExtentMapper).InitializedExtents(c.path)
			if err != nil || n != int64(c.init) || !bytes.Equal(readExtents(t, img, ex), c.data) {
				t.Errorf("InitializedExtents at %d: %d, %v", c.init, n, err)
			}
			if _, err := fs.(ExtentMapper).Extents(c.path); !errors.Is(err, ErrUninitialized) {
				t.Errorf("Extents at %d: %v", c.init, err)
			}
		}
		fs.Close()
	}
}

// FuzzInitializedSize: whole and ranged reads agree, never show a byte of a
// cluster past the initialized size, and neither panics.
func FuzzInitializedSize(f *testing.F) {
	f.Add(uint32(20000), uint64(5000), uint8(0), int64(3), int64(4), uint32(4096), uint16(300))
	f.Add(uint32(200000), uint64(70000), uint8(4), int64(20), int64(1), uint32(65536), uint16(9000))
	f.Add(uint32(1), uint64(1<<63), uint8(31), int64(1<<62), int64(1<<62), uint32(0), uint16(1))
	f.Fuzz(func(t *testing.T, size uint32, init uint64, comp uint8, l1, s1 int64, off uint32, n uint16) {
		r, _ := staleVolume(64)
		a := &attribute{typeCode: attrData, nonResident: true, realSize: uint64(size % (1 << 20)), initSize: init, compUnit: uint16(comp),
			runs: []dataRun{{lengthClusters: l1, startCluster: s1}, {lengthClusters: 16, startCluster: 30}, {lengthClusters: 2, sparse: true, startCluster: -1}}}
		if comp != 0 {
			a.flags = attrFlagCompressed
		}
		whole, err := r.readAttrData(a)
		if err != nil {
			return
		}
		if init < uint64(len(whole)) && bytes.ContainsFunc(whole[init:], func(c rune) bool { return c != 0 }) {
			t.Fatalf("stale bytes past the initialized size %d", init)
		}
		file, err := r.openAttr(a)
		if err != nil {
			t.Fatalf("read whole but not opened: %v", err)
		}
		if int64(off) >= file.Size() {
			return
		}
		buf := make([]byte, n)
		got, _ := file.ReadAt(buf, int64(off))
		if end := int64(off) + int64(got); end <= int64(len(whole)) && !bytes.Equal(buf[:got], whole[off:end]) {
			t.Fatalf("the range at %d differs from the whole read", off)
		}
	})
}
