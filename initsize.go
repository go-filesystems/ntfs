package filesystem_ntfs

// initsize.go — the initialized size of a non-resident attribute (header offset
// 0x38). Bytes of the stream from it up to the data size read as zeros whatever
// the clusters hold: NTFS allocates them without writing them, so they still
// carry the content of whatever file owned them before.
//
// References: https://flatcap.github.io/linux-ntfs/ntfs/concepts/attribute_header.html
// ("Initialized data size of the stream"); ntfs-3g libntfs-3g/attrib.c,
// ntfs_attr_pread_i ("Zero out reads beyond initialized size.").

import "math"

// clearUninit zeroes the part of b, the content of a stream from offset 0, that
// lies at or past the initialized size.
func clearUninit(b []byte, initSize uint64) {
	if initSize < uint64(len(b)) {
		clear(b[initSize:])
	}
}

// readCompressedInit is readCompressedRuns for an attribute whose initialized
// size is below its data size. The compression units that start at or past it are
// never decoded: their clusters hold stale bytes, which need not be valid LZNT1.
func (r *realNTFS) readCompressedInit(a *attribute) ([]byte, error) {
	// The units left out must still exist in the image, as for any other read.
	if err := r.checkRunsBacked(a.runs, int64(min(a.realSize, math.MaxInt64)), true); err != nil {
		return nil, err
	}
	b, err := r.readCompressedRuns(holeAfter(a.runs, r.initClusters(a)), a.realSize, a.compUnit)
	if err != nil {
		return nil, err
	}
	clearUninit(b, a.initSize)
	return b, nil
}

// initClusters returns the number of clusters of the compression units that hold
// at least one initialized byte, math.MaxInt64 when it cannot be computed (the
// caller then reads every unit, and the geometry is refused there).
func (r *realNTFS) initClusters(a *attribute) int64 {
	cs := r.boot.clusterSize()
	if cs <= 0 || a.compUnit > 30 || a.initSize > math.MaxInt64 {
		return math.MaxInt64
	}
	unitClusters := int64(1) << a.compUnit
	unitBytes, ok := mulCheck(unitClusters, cs)
	if !ok {
		return math.MaxInt64
	}
	units := int64(a.initSize) / unitBytes
	if int64(a.initSize)%unitBytes != 0 {
		units++
	}
	// units*unitBytes is within one unit of an int64, and a cluster is at least
	// one byte, so only the last unit can overflow.
	n, ok := mulCheck(units, unitClusters)
	if !ok {
		return math.MaxInt64
	}
	return n
}

// holeAfter returns runs with every cluster from keep on turned into a hole.
func holeAfter(runs []dataRun, keep int64) []dataRun {
	out := make([]dataRun, 0, len(runs)+1)
	for _, run := range runs {
		n := min(run.lengthClusters, keep)
		if n > 0 {
			head := run
			head.lengthClusters = n
			out = append(out, head)
			keep -= n
		}
		if rest := run.lengthClusters - n; rest > 0 {
			out = append(out, dataRun{lengthClusters: rest, startCluster: -1, sparse: true})
		}
	}
	return out
}
