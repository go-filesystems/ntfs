package filesystem_ntfs

// Real on-disk NTFS reader.
//
// This file implements a *read-only* foundation for genuine NTFS
// volumes, parsed straight off the on-disk structures (boot sector,
// $MFT, FILE records, attributes, runlists and directory indexes). It
// lives ALONGSIDE the legacy NTFSIMG1 mock driver in this package: Open
// sniffs the boot sector and routes real NTFS images here while the
// custom "NTFSIMG1" blob format keeps using the original code path.
//
// What is implemented and verified (see real_ntfs_test.go):
//   - Boot sector / BPB parse (bytes-per-sector, sectors-per-cluster,
//     $MFT cluster, clusters-per-MFT-record incl. the signed/2^-n form,
//     MFT record size).
//   - FILE record parse with update-sequence-array (USA) fixup and an
//     attribute walk.
//   - $STANDARD_INFORMATION (0x10), $FILE_NAME (0x30), resident and
//     non-resident $DATA (0x80) including data-run (runlist) decoding.
//   - Directory listing via $INDEX_ROOT (0x90) and $INDEX_ALLOCATION
//     (0xA0) with the INDX block USA fixup.
//   - Symlink/junction target reads via the $REPARSE_POINT attribute
//     (0xC0): ReadLink parses the REPARSE_DATA_BUFFER for the symlink
//     (IO_REPARSE_TAG_SYMLINK) and mount-point (IO_REPARSE_TAG_MOUNT_POINT)
//     tags, plus the ntfs-3g / Services-for-Unix "IntxLNK" $DATA form, and
//     returns the target path.
//   - LZNT1-compressed non-resident data: readCompressedRuns walks the
//     runlist a compression unit at a time and decompresses each unit
//     (see real_ntfs_features.go). Sparse runs read back as zeroes.
//   - Named data streams (ADS): every $DATA stream is enumerable and
//     readable through the StreamReader capability interface.
//   - $ATTRIBUTE_LIST (0x20): attributes that spill into extension FILE
//     records are stitched back together, concatenating split non-resident
//     runlists in VCN order (see resolveAttributes).
//   - ReadFile / ListDir / Stat / ReadLink / ListStreams / ReadStream
//     wired to the above.
//
//   - Case-insensitive path lookup through $UpCase, and the volume dirty
//     flag (DirtyReporter); see real_ntfs_volume.go.
//
// What is intentionally NOT implemented here: any write path (every mutator
// returns a *ReadOnlyError, errors.Is ErrReadOnlyVolume), $Bitmap
// accounting, $LogFile replay, and EFS-encrypted ($EFS) data (which cannot
// be materialised without the user's decryption keys). These are tracked as
// follow-up issues.

import (
	"encoding/binary"
	"fmt"
	"io"
	iofs "io/fs"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-volumes/safeio"
)

const (
	// oemIDOffset is the byte offset of the 8-byte OEM identifier in the
	// boot sector. Real NTFS volumes carry the literal "NTFS    ".
	oemIDOffset = 3
	oemIDNTFS   = "NTFS    "

	// bootSignatureOffset is the offset of the 0xAA55 boot signature.
	bootSignatureOffset = 510
	bootSignature       = 0xAA55

	// Well-known MFT record numbers.
	mftRecordMFT  = 0 // $MFT itself
	mftRecordRoot = 5 // the root directory "."

	// Attribute type codes.
	attrStandardInformation = 0x10
	attrAttributeList       = 0x20
	attrFileName            = 0x30
	attrData                = 0x80
	attrIndexRoot           = 0x90
	attrIndexAllocation     = 0xA0
	attrReparsePoint        = 0xC0
	attrEnd                 = 0xFFFFFFFF

	// Attribute flags word (record header offset 0x0C).
	attrFlagCompressed = 0x0001 // LZNT1-compressed non-resident data
	attrFlagEncrypted  = 0x4000 // EFS-encrypted (not decodable without keys)
	attrFlagSparse     = 0x8000 // sparse non-resident data

	// LZNT1 compression: one decompressed sub-block ("chunk") is 4096 bytes.
	lznt1ChunkSize = 0x1000

	// intxLnkMagic is the 8-byte marker ntfs-3g / Services-for-Unix write at
	// the head of a symlink's $DATA when the link is stored as a system file
	// rather than as a $REPARSE_POINT. The UTF-16LE target path follows it.
	intxLnkMagic = "IntxLNK\x01"

	// maxAttrListRecords bounds how many distinct extension MFT records one
	// $ATTRIBUTE_LIST may pull in, so a malicious list cannot fan out into an
	// unbounded read storm.
	maxAttrListRecords = 4096

	// Reparse-point tags that name a path target. NTFS stores symbolic
	// links and directory junctions (mount points) as a $REPARSE_POINT
	// attribute (0xC0) whose body is a REPARSE_DATA_BUFFER opened by a
	// 32-bit tag. Only these two tags carry a substitute/print name pair.
	reparseTagSymlink    = 0xA000000C // IO_REPARSE_TAG_SYMLINK
	reparseTagMountPoint = 0xA0000003 // IO_REPARSE_TAG_MOUNT_POINT

	// reparseHeaderLen is the fixed REPARSE_DATA_BUFFER header: a 4-byte
	// ReparseTag, a 2-byte ReparseDataLength and a 2-byte Reserved field.
	reparseHeaderLen = 8

	// symlinkPathBufOff / mountPointPathBufOff are the byte offsets of the
	// PathBuffer within the tag-specific payload (i.e. after the 8-byte
	// REPARSE_DATA_BUFFER header). A SymbolicLinkReparseBuffer has four
	// 2-byte name offset/length fields (8 bytes) followed by a 4-byte Flags
	// field before its PathBuffer; a MountPointReparseBuffer has the same
	// four fields but no Flags word.
	symlinkPathBufOff    = 12
	mountPointPathBufOff = 8

	// $FILE_NAME namespace values.
	fileNameNamespacePOSIX  = 0
	fileNameNamespaceWin32  = 1
	fileNameNamespaceDOS    = 2
	fileNameNamespaceWinDOS = 3

	// INDEX_ENTRY flags.
	indexEntryHasSubNode = 0x01
	indexEntryLast       = 0x02

	// FILE record header flags.
	fileRecordInUse     = 0x0001
	fileRecordDirectory = 0x0002

	// Hardening limits for untrusted images. NTFS records are tiny by
	// spec; these ceilings reject malicious geometry before it reaches a
	// make()/slice and turns into an OOM or an out-of-bounds panic.
	//
	// maxRecordSize caps a single MFT FILE record / INDX block. The NTFS
	// spec allows 512B..64KiB; we allow up to 1 MiB of slack and reject
	// anything larger (e.g. the ~2 GiB a signed-shift byte can produce).
	maxRecordSize = 1 << 20 // 1 MiB
	// maxDataSize caps the logical size of any non-resident attribute we
	// will buffer in memory (e.g. a $DATA stream or an $INDEX_ALLOCATION).
	// 1 GiB is far larger than any directory index or metadata stream this
	// read-only foundation legitimately materialises, while still bounding
	// a 2^63 realSize field to a graceful error.
	maxDataSize = 1 << 30 // 1 GiB
	// maxRunLengthClusters bounds the cluster count of a single data run so
	// an 8-byte length field of 0x7FFF...FF cannot drive run arithmetic to
	// overflow or a huge allocation. 2^40 clusters is a petabyte-scale
	// ceiling that no legitimate run reaches.
	maxRunLengthClusters = int64(1) << 40
	// maxCompUnitBytes caps the byte size of one compression unit. Linux ntfs3
	// writes only 2^4 = 16 clusters per unit (NTFS_LZNT_CUNIT) and refuses to
	// compress above a 4096-byte cluster (NTFS_LZNT_MAX_CLUSTER), so a unit is
	// at most 16 * 4096 = 64 KiB. A hostile exponent (up to 30) times the
	// cluster size would otherwise size the LZNT1 output buffer at hundreds of
	// GiB before a single byte is decoded.
	maxCompUnitBytes = 64 << 10
	// maxIntxLinkBytes bounds the $DATA of an IntxLNK symlink: the 8-byte
	// marker plus a UTF-16 path of at most 32767 characters. ReadLink reads
	// the whole default stream to look for the marker, so a larger file is
	// not a link and must not be materialised to find that out.
	maxIntxLinkBytes = 8 + 2*32768
	// minBytesPerSector is the smallest sane sector size; NTFS uses 512 and
	// up. Anything below this (notably 1, which makes sectorEnd-2 negative)
	// is rejected. The boot field is a uint16 so the value is already
	// bounded above by 64 KiB; we only need a floor plus a power-of-two
	// requirement.
	minBytesPerSector = 512
	// fixupStride is the multi-sector-transfer stride: every 512 bytes of a
	// FILE record or INDX block ends in an update-sequence word, regardless of
	// the volume's sector size (a 4Kn volume still uses 512).
	fixupStride = 512
)

// bootSector holds the parsed BIOS Parameter Block fields the reader
// needs. All multi-byte fields are little-endian on disk.
type bootSector struct {
	bytesPerSector    uint32
	sectorsPerCluster uint32
	mftCluster        uint64 // $MftClusterNumber
	mftRecordSize     uint32 // bytes per FILE record
	indexRecordSize   uint32 // bytes per INDX block
	totalSectors      uint64 // boot sector 0x28; 0 = unknown
}

func (b *bootSector) clusterSize() int64 {
	return int64(b.bytesPerSector) * int64(b.sectorsPerCluster)
}

// realNTFS is the read-only driver for genuine NTFS volumes. It
// satisfies the same FS interface as the legacy ntfsFS so Open can hand
// either back to callers transparently.
type realNTFS struct {
	f          diskRW
	partOffset int64
	boot       bootSector

	// mftRuns is the decoded runlist for $MFT's $DATA, used to map an
	// arbitrary MFT record number to a byte offset even when the MFT is
	// fragmented.
	mftRuns []dataRun

	// maxData is the ceiling on the bytes one attribute read may allocate;
	// zero means DefaultMaxDataSize. See SetMaxDataSize.
	maxData int64

	// upcase is the volume's $UpCase table, loaded once by loadUpCase.
	upcaseOnce sync.Once
	upcase     []uint16
}

// DefaultMaxDataSize is the most bytes one ReadFile / ReadStream / directory
// read will materialise from a real NTFS volume unless SetMaxDataSize says
// otherwise. A sparse file legitimately reads back as far more bytes than the
// image holds, so this is a ceiling on the amplification, not a structural
// bound; the structural bounds (a run must lie inside the image, metadata is
// never sparse) are applied first.
const DefaultMaxDataSize = maxDataSize

// ErrTooLarge is wrapped by the error a read returns when the data it would
// have to materialise exceeds the ceiling. Test it with errors.Is.
var ErrTooLarge = safeio.ErrTooLarge

// DataLimiter is implemented by the filesystem Open and OpenReader return for
// a genuine NTFS volume. A caller reading untrusted images asserts for it to
// lower the per-read ceiling:
//
//	if l, ok := fs.(ntfs.DataLimiter); ok {
//	    l.SetMaxDataSize(64 << 20)
//	}
type DataLimiter interface {
	// SetMaxDataSize sets the most bytes one read may allocate. n <= 0
	// restores DefaultMaxDataSize. A read over the ceiling fails with an error
	// wrapping ErrTooLarge before anything is allocated.
	SetMaxDataSize(n int64)
}

var _ DataLimiter = (*realNTFS)(nil)

// SetMaxDataSize implements DataLimiter.
func (r *realNTFS) SetMaxDataSize(n int64) {
	if n <= 0 {
		n = 0
	}
	r.maxData = n
}

// dataLimit is the ceiling in force for this volume.
func (r *realNTFS) dataLimit() int64 {
	if r.maxData > 0 {
		return r.maxData
	}
	return maxDataSize
}

var (
	_ filesystem.Filesystem = (*realNTFS)(nil)
	_ FS                    = (*realNTFS)(nil)
)

// dataRun is one extent of a non-resident attribute: lengthClusters
// clusters starting at startCluster. A sparse run has startCluster == -1
// and represents a hole (zeroes).
type dataRun struct {
	lengthClusters int64
	startCluster   int64
	sparse         bool
}

// looksLikeRealNTFS reports whether the first sector at partOffset is a
// real NTFS boot sector (OEM id "NTFS    " plus the 0xAA55 signature).
func looksLikeRealNTFS(f io.ReaderAt, partOffset int64) bool {
	buf := make([]byte, 512)
	if _, err := f.ReadAt(buf, partOffset); err != nil && err != io.EOF {
		return false
	}
	if string(buf[oemIDOffset:oemIDOffset+len(oemIDNTFS)]) != oemIDNTFS {
		return false
	}
	if binary.LittleEndian.Uint16(buf[bootSignatureOffset:]) != bootSignature {
		return false
	}
	return true
}

// openRealNTFS parses the boot sector and $MFT runlist and returns a
// read-only driver. The caller has already verified looksLikeRealNTFS.
func openRealNTFS(f diskRW, partOffset int64) (*realNTFS, error) {
	r := &realNTFS{f: f, partOffset: partOffset}
	if err := r.parseBoot(); err != nil {
		return nil, err
	}
	if err := r.loadMFTRuns(); err != nil {
		return nil, err
	}
	return r, nil
}

// parseBoot decodes the BIOS Parameter Block.
func (r *realNTFS) parseBoot() error {
	buf := make([]byte, 512)
	if _, err := r.f.ReadAt(buf, r.partOffset); err != nil && err != io.EOF {
		return fmt.Errorf("ntfs: read boot sector: %w", err)
	}
	bps := uint32(binary.LittleEndian.Uint16(buf[0x0B:]))
	spc := uint32(buf[0x0D])
	if spc == 0 {
		return fmt.Errorf("ntfs: invalid BPB (bytes/sector=%d sectors/cluster=%d)", bps, spc)
	}
	// H4: a bytes-per-sector value of 0 or 1 makes sectorEnd-2 negative in
	// applyFixup; a non-power-of-two confuses sector arithmetic. Require a
	// power of two in [512, 64KiB].
	if !isPowerOfTwo(bps) || bps < minBytesPerSector {
		return fmt.Errorf("ntfs: invalid bytes-per-sector %d (must be a power of two >= %d)",
			bps, minBytesPerSector)
	}
	mftClus := binary.LittleEndian.Uint64(buf[0x30:])

	b := bootSector{
		bytesPerSector:    bps,
		sectorsPerCluster: spc,
		mftCluster:        mftClus,
		totalSectors:      binary.LittleEndian.Uint64(buf[0x28:]),
	}
	b.mftRecordSize = decodeClustersPerRecord(int8(buf[0x40]), b.clusterSize())
	b.indexRecordSize = decodeClustersPerRecord(int8(buf[0x44]), b.clusterSize())
	// M1: clamp record sizes to a sane ceiling; a signed-shift byte can
	// otherwise produce a ~2 GiB record size that OOMs the make() in
	// readFileRecordAt / the INDX walk.
	if b.mftRecordSize == 0 || b.mftRecordSize > maxRecordSize {
		return fmt.Errorf("ntfs: invalid MFT record size %d", b.mftRecordSize)
	}
	if b.indexRecordSize > maxRecordSize {
		return fmt.Errorf("ntfs: invalid index record size %d", b.indexRecordSize)
	}
	r.boot = b
	return nil
}

// isPowerOfTwo reports whether v is a non-zero power of two.
func isPowerOfTwo(v uint32) bool { return v != 0 && v&(v-1) == 0 }

// decodeClustersPerRecord interprets the signed "clusters per record"
// byte used for both MFT records (0x40) and index records (0x44). A
// positive value is a cluster count; a negative value v means the record
// is 2^(-v) bytes (the common case when a record is smaller than a
// cluster, e.g. -10 => 1024 bytes).
func decodeClustersPerRecord(v int8, clusterSize int64) uint32 {
	if v >= 0 {
		// M1: positive cluster counts are bounded by the caller clamping
		// the result to maxRecordSize, but guard the multiply against
		// overflow so a huge clusterSize cannot wrap into a small value.
		sz := int64(v) * clusterSize
		if clusterSize != 0 && sz/clusterSize != int64(v) {
			return 0 // overflow → rejected by the caller's size check
		}
		if sz < 0 || sz > math.MaxUint32 {
			return 0
		}
		return uint32(sz)
	}
	// M2: a negative byte v means 2^(-v) bytes. Restrict the shift to
	// [9,16] (512 B .. 64 KiB records); anything outside that range (e.g.
	// -31 => 2 GiB) is rejected with a zero the caller treats as invalid.
	shift := -int(v)
	if shift < 9 || shift > 16 {
		return 0
	}
	return uint32(int64(1) << uint(shift))
}

// loadMFTRuns reads MFT record 0 ($MFT) to recover its $DATA runlist so
// the reader can locate any MFT record even on a fragmented volume. $MFT
// record 0 is always at $MftClusterNumber and is self-describing.
func (r *realNTFS) loadMFTRuns() error {
	// A hostile $MftClusterNumber (e.g. 0xFFFF...FF) would make the byte
	// offset negative or overflow; compute it with the same guards
	// mftRecordOffset uses so a corrupt boot sector yields an error rather
	// than a negative ReadAt offset (and a slice-bounds panic).
	off, ok := r.mftRecordOffset(mftRecordMFT)
	if !ok {
		return fmt.Errorf("ntfs: $MFT record offset unreachable")
	}
	rec, err := r.readFileRecordAt(off)
	if err != nil {
		return fmt.Errorf("ntfs: read $MFT record: %w", err)
	}
	for _, a := range rec.attrs {
		if a.typeCode == attrData && a.name == "" {
			if a.nonResident {
				r.mftRuns = a.runs
				return nil
			}
		}
	}
	return fmt.Errorf("ntfs: $MFT has no non-resident $DATA")
}

// mftRecordOffset maps a record number to its absolute byte offset using
// the $MFT runlist. Returns (offset, true) when the record is reachable.
func (r *realNTFS) mftRecordOffset(recNo uint64) (int64, bool) {
	// Bytes into the $MFT $DATA stream where this record begins. recNo and
	// mftRecordSize are both bounded (record size <= 1 MiB), but compute the
	// product overflow-safely anyway.
	target, ok := mulCheck(int64(recNo), int64(r.boot.mftRecordSize))
	if !ok {
		return 0, false
	}
	cs := r.boot.clusterSize()
	// Special-case: before loadMFTRuns populates mftRuns we still need
	// record 0; it sits at mftCluster. A hostile $MftClusterNumber must not
	// produce a negative or overflowing byte offset.
	if r.mftRuns == nil {
		base, ok := mulCheck(int64(r.boot.mftCluster), cs)
		if !ok || int64(r.boot.mftCluster) < 0 {
			return 0, false
		}
		abs, ok := addCheck(base, target)
		if !ok {
			return 0, false
		}
		abs, ok = addCheck(abs, r.partOffset)
		if !ok || abs < 0 {
			return 0, false
		}
		return abs, true
	}
	var streamPos int64 // byte position of the start of the current run
	for _, run := range r.mftRuns {
		// M4: overflow-safe run arithmetic. A malicious $MFT runlist could
		// otherwise drive lengthClusters*cs or startCluster*cs negative and
		// misdirect a record read.
		runBytes, ok := mulCheck(run.lengthClusters, cs)
		if !ok {
			return 0, false
		}
		streamEnd, ok := addCheck(streamPos, runBytes)
		if !ok {
			return 0, false
		}
		if target < streamEnd {
			if run.sparse {
				return 0, false
			}
			within := target - streamPos
			base, ok := mulCheck(run.startCluster, cs)
			if !ok {
				return 0, false
			}
			abs, ok := addCheck(base, within)
			if !ok {
				return 0, false
			}
			abs, ok = addCheck(abs, r.partOffset)
			if !ok || abs < 0 {
				return 0, false
			}
			return abs, true
		}
		streamPos = streamEnd
	}
	return 0, false
}

// mulCheck returns a*b and whether the product fit in int64 without
// overflow (treating a*b as a non-negative byte count: a negative operand
// or a wrapped result reports !ok).
func mulCheck(a, b int64) (int64, bool) {
	if a < 0 || b < 0 {
		return 0, false
	}
	if a == 0 || b == 0 {
		return 0, true
	}
	p := a * b
	if p/b != a || p < 0 {
		return 0, false
	}
	return p, true
}

// addCheck returns a+b and whether the sum fit in int64 without overflow.
func addCheck(a, b int64) (int64, bool) {
	s := a + b
	if (b > 0 && s < a) || (b < 0 && s > a) {
		return 0, false
	}
	return s, true
}

// ---- FILE record parsing ----

type fileRecord struct {
	flags uint16
	// seq is the record's sequence number (header 0x10); a directory entry's
	// reference carries the value the record had when the entry was written.
	seq uint16
	// baseRecord is the base-record number a record claims (header 0x20, low 48
	// bits); 0 for a base record.
	baseRecord uint64
	// baseSeq is the sequence half of that base reference (top 16 bits).
	baseSeq uint16
	attrs   []attribute
}

func (fr *fileRecord) isDir() bool { return fr.flags&fileRecordDirectory != 0 }

type attribute struct {
	typeCode    uint32
	name        string
	nonResident bool

	// flags is the attribute flags word (record header offset 0x0C):
	// bit 0x0001 = compressed, 0x4000 = encrypted, 0x8000 = sparse.
	flags uint16
	// attrID is the per-record attribute instance id (record header offset
	// 0x0E), used to disambiguate attribute-list fragments.
	attrID uint16

	// resident payload
	residentData []byte

	// non-resident payload
	runs     []dataRun
	realSize uint64 // logical data size in bytes (authoritative on the VCN-0 fragment)
	initSize uint64 // initialized size (offset 0x38); bytes past it read as zeros
	// vcnGap is set by mergeAttributes when the fragments of an attribute list
	// are not contiguous in VCN, so the stitched runlist cannot be trusted to
	// map a file offset to a cluster.
	vcnGap bool
	// startVCN/lastVCN bound the runlist fragment this attribute record
	// carries. A single-record attribute starts at VCN 0; attribute-list
	// fragments carry successive VCN ranges that resolveAttributes stitches
	// back into one logical attribute.
	startVCN uint64
	lastVCN  uint64
	// compUnit is the compression-unit size exponent from the non-resident
	// header (offset 0x22): the unit spans 2^compUnit clusters. Zero means the
	// stream is not compressed.
	compUnit uint16
}

// isCompressed reports whether this attribute stores LZNT1-compressed data (a
// non-zero compression unit and the compressed flag set).
func (a *attribute) isCompressed() bool {
	return a.nonResident && a.compUnit != 0 && a.flags&attrFlagCompressed != 0
}

// readFileRecordAt reads one FILE record at an absolute byte offset,
// applies the update-sequence-array fixup and parses its attributes.
func (r *realNTFS) readFileRecordAt(off int64) (*fileRecord, error) {
	buf := make([]byte, r.boot.mftRecordSize)
	if _, err := r.f.ReadAt(buf, off); err != nil && err != io.EOF {
		return nil, err
	}
	return r.parseFileRecord(buf)
}

// readFileRecord reads MFT record recNo and, when the record carries an
// $ATTRIBUTE_LIST (0x20), stitches in the attributes that spilled into
// extension records so callers see one complete attribute set.
func (r *realNTFS) readFileRecord(recNo uint64) (*fileRecord, error) {
	fr, err := r.readFileRecordRaw(recNo)
	if err != nil {
		return nil, err
	}
	if err := r.resolveAttributes(recNo, fr); err != nil {
		return nil, err
	}
	return fr, nil
}

// readFileRecordRaw reads MFT record recNo WITHOUT following any
// $ATTRIBUTE_LIST. resolveAttributes uses it to pull in extension records
// without recursing back through the attribute-list machinery.
func (r *realNTFS) readFileRecordRaw(recNo uint64) (*fileRecord, error) {
	off, ok := r.mftRecordOffset(recNo)
	if !ok {
		return nil, fmt.Errorf("ntfs: MFT record %d unreachable", recNo)
	}
	return r.readFileRecordAt(off)
}

func (r *realNTFS) parseFileRecord(buf []byte) (*fileRecord, error) {
	if len(buf) < 0x30 {
		return nil, fmt.Errorf("ntfs: short FILE record")
	}
	if string(buf[0:4]) != "FILE" {
		return nil, fmt.Errorf("ntfs: bad FILE magic %q", buf[0:4])
	}
	usaOffset := binary.LittleEndian.Uint16(buf[0x04:])
	usaCount := binary.LittleEndian.Uint16(buf[0x06:])
	if err := applyFixup(buf, usaOffset, usaCount); err != nil {
		return nil, fmt.Errorf("ntfs: FILE fixup: %w", err)
	}

	// ntfs-3g ntfs_mft_record_check: the allocated size (0x1C) must be the
	// record size and the used size (0x18) must fit in it. Compared in uint64
	// (M17) so a value >= 2^31 cannot go negative on a 32-bit int.
	if used, alloc := binary.LittleEndian.Uint32(buf[0x18:]), binary.LittleEndian.Uint32(buf[0x1C:]); uint64(alloc) != uint64(len(buf)) || used > alloc {
		return nil, fmt.Errorf("ntfs: FILE record sizes inconsistent (used %d, allocated %d, record %d)", used, alloc, len(buf))
	}

	flags := binary.LittleEndian.Uint16(buf[0x16:])
	firstAttr := binary.LittleEndian.Uint16(buf[0x14:])

	fr := &fileRecord{flags: flags, seq: binary.LittleEndian.Uint16(buf[0x10:])}
	if len(buf) >= 0x28 {
		rawBase := binary.LittleEndian.Uint64(buf[0x20:])
		fr.baseRecord = rawBase & 0xFFFFFFFFFFFF
		fr.baseSeq = uint16(rawBase >> 48)
	}
	off := int(firstAttr)
	for off+4 <= len(buf) {
		typeCode := binary.LittleEndian.Uint32(buf[off:])
		if typeCode == attrEnd {
			break
		}
		if off+8 > len(buf) {
			break
		}
		// M17: compare in uint64 before converting. On a 32-bit int a length
		// >= 2^31 converts negative and off+recLen can wrap, passing the
		// bound and then slicing with a negative length (panic).
		recLen64 := uint64(binary.LittleEndian.Uint32(buf[off+4:]))
		if recLen64 == 0 || recLen64 > uint64(len(buf)-off) {
			return nil, fmt.Errorf("ntfs: bad attribute length %d at %d", recLen64, off)
		}
		recLen := int(recLen64)
		a, err := r.parseAttribute(buf[off : off+recLen])
		if err != nil {
			return nil, err
		}
		fr.attrs = append(fr.attrs, a)
		off += recLen
	}
	return fr, nil
}

// parseAttribute decodes one attribute record (header + body).
func (r *realNTFS) parseAttribute(buf []byte) (attribute, error) {
	var a attribute
	// C1: the fixed-offset reads below (buf[8], buf[10:], buf[0x10:],
	// buf[0x14:]) require a full resident attribute header. The caller only
	// guarantees recLen>0, so a short attribute would panic without this.
	if err := safeio.CheckBounds(0, 0x18, len(buf)); err != nil {
		return a, fmt.Errorf("ntfs: short attribute header: %w", err)
	}
	a.typeCode = binary.LittleEndian.Uint32(buf[0:])
	nonResident := buf[8]
	nameLen := int(buf[9])
	nameOff := int(binary.LittleEndian.Uint16(buf[10:]))
	a.flags = binary.LittleEndian.Uint16(buf[0x0C:])
	a.attrID = binary.LittleEndian.Uint16(buf[0x0E:])
	if nameLen > 0 {
		if name, err := safeio.Slice(buf, nameOff, nameLen*2); err == nil {
			a.name = decodeUTF16(name)
		}
	}
	if nonResident == 0 {
		// Resident attribute.
		contentLen := int(binary.LittleEndian.Uint32(buf[0x10:]))
		contentOff := int(binary.LittleEndian.Uint16(buf[0x14:]))
		content, err := safeio.Slice(buf, contentOff, contentLen)
		if err != nil {
			return a, fmt.Errorf("ntfs: resident attr content out of range: %w", err)
		}
		a.residentData = append([]byte(nil), content...)
		a.realSize = uint64(contentLen)
		return a, nil
	}
	// Non-resident attribute. The runlist-offset (0x20) and real-size
	// (0x30) fields live in the extended (non-resident) header, so require
	// at least 0x40 bytes before reading them.
	if err := safeio.CheckBounds(0, 0x40, len(buf)); err != nil {
		return a, fmt.Errorf("ntfs: short non-resident attribute header: %w", err)
	}
	a.nonResident = true
	a.startVCN = binary.LittleEndian.Uint64(buf[0x10:])
	a.lastVCN = binary.LittleEndian.Uint64(buf[0x18:])
	a.compUnit = binary.LittleEndian.Uint16(buf[0x22:])
	// The real-size field (0x30) is only meaningful on the first fragment
	// (startVCN 0); later attribute-list fragments repeat the allocated size
	// but resolveAttributes takes realSize from the VCN-0 fragment.
	a.realSize = binary.LittleEndian.Uint64(buf[0x30:])
	if len(buf) >= 0x40 {
		a.initSize = binary.LittleEndian.Uint64(buf[0x38:])
	}
	runOff := int(binary.LittleEndian.Uint16(buf[0x20:]))
	runData, err := safeio.Slice(buf, runOff, len(buf)-runOff)
	if err != nil {
		return a, fmt.Errorf("ntfs: bad runlist offset: %w", err)
	}
	runs, err := decodeRunList(runData)
	if err != nil {
		return a, err
	}
	a.runs = runs
	return a, nil
}

// applyFixup performs the NTFS update-sequence-array correction. The
// USA's first word is the update sequence number; the remaining words
// are the original last two bytes of each sector. On disk, the last two
// bytes of every sector in the record hold the USN; this routine
// verifies that and restores the saved bytes.
//
// L14 (audit 2026-12-11): the fixup is mandatory and exact. The stride is
// always 512 bytes (NTFS_BLOCK_SIZE in ntfs-3g, the "sector" of the Linux-NTFS
// documentation's multi-sector transfer protection) whatever the volume's
// bytes-per-sector, and the array must hold one USN plus one word per 512
// bytes of the record. A count of 0, or one that covers only the first sectors,
// would otherwise leave later sectors unverified (torn writes accepted) and
// their last two bytes holding the USN instead of data.
func applyFixup(buf []byte, usaOffset, usaCount uint16) error {
	if len(buf) == 0 || len(buf)%fixupStride != 0 {
		return fmt.Errorf("record size %d is not a multiple of %d", len(buf), fixupStride)
	}
	if want := len(buf)/fixupStride + 1; int(usaCount) != want {
		return fmt.Errorf("USA count %d, want %d for a %d-byte record", usaCount, want, len(buf))
	}
	uo := int(usaOffset)
	if uo%2 != 0 || uo < 6 {
		return fmt.Errorf("USA offset %d misaligned or inside the header", uo)
	}
	if err := safeio.CheckBounds(uo, int(usaCount)*2, len(buf)); err != nil {
		return fmt.Errorf("USA out of range: %w", err)
	}
	// The array must not overlap the first sector's trailing word it protects.
	if uo+int(usaCount)*2 > fixupStride-2 {
		return fmt.Errorf("USA overlaps the first sector's tail")
	}
	usn := buf[uo : uo+2]
	sectors := int(usaCount) - 1
	for i := 0; i < sectors; i++ {
		sectorEnd := (i + 1) * fixupStride
		tail := buf[sectorEnd-2 : sectorEnd]
		if tail[0] != usn[0] || tail[1] != usn[1] {
			return fmt.Errorf("fixup mismatch in sector %d", i)
		}
		saved := buf[uo+2+i*2 : uo+2+i*2+2]
		tail[0] = saved[0]
		tail[1] = saved[1]
	}
	return nil
}

// decodeRunList decodes an NTFS data-run list into extents. Each run
// begins with a header byte: low nibble = byte count of the length
// field, high nibble = byte count of the (signed, relative) offset
// field. A zero header terminates the list. A run with a zero-length
// offset field is sparse (a hole).
func decodeRunList(buf []byte) ([]dataRun, error) {
	var runs []dataRun
	var prevLCN int64
	i := 0
	// A runlist cannot have more runs than it has bytes (each run is at
	// least 2 bytes: a non-zero header + one length byte); bound the walk
	// so a degenerate buffer cannot spin.
	guard := safeio.NewLoopGuard(len(buf) + 1)
	for i < len(buf) {
		if err := guard.Next(); err != nil {
			return nil, fmt.Errorf("ntfs: runlist: %w", err)
		}
		header := buf[i]
		if header == 0 {
			break
		}
		i++
		lenBytes := int(header & 0x0F)
		offBytes := int(header >> 4)
		if lenBytes == 0 || i+lenBytes+offBytes > len(buf) {
			return nil, fmt.Errorf("ntfs: malformed data run")
		}
		length := int64(readUintLE(buf[i : i+lenBytes]))
		i += lenBytes
		// H3: bound the cluster count so an 8-byte length of 0x7FFF...FF
		// cannot feed H1/H2. A negative (top-bit-set) length is also
		// rejected.
		if length < 0 || length > maxRunLengthClusters {
			return nil, fmt.Errorf("ntfs: data run length %d out of range", length)
		}

		run := dataRun{lengthClusters: length}
		if offBytes == 0 {
			run.sparse = true
			run.startCluster = -1
		} else {
			delta := readIntLE(buf[i : i+offBytes])
			i += offBytes
			prevLCN += delta
			// H3: a non-sparse run must reference a non-negative cluster;
			// reject a runlist that decodes to a negative LCN so the
			// startCluster*cs arithmetic downstream stays non-negative.
			if prevLCN < 0 {
				return nil, fmt.Errorf("ntfs: data run negative start cluster %d", prevLCN)
			}
			run.startCluster = prevLCN
		}
		runs = append(runs, run)
	}
	return runs, nil
}

// readUintLE reads up to 8 little-endian bytes as an unsigned integer.
func readUintLE(b []byte) uint64 {
	var v uint64
	for i := len(b) - 1; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v
}

// readIntLE reads up to 8 little-endian bytes as a sign-extended signed
// integer (used for run offset deltas, which are relative and signed).
func readIntLE(b []byte) int64 {
	if len(b) == 0 {
		return 0
	}
	var v int64
	for i := len(b) - 1; i >= 0; i-- {
		v = v<<8 | int64(b[i])
	}
	// Sign-extend from the top bit of the most significant byte.
	shift := uint(64 - 8*len(b))
	v = (v << shift) >> shift
	return v
}

// decodeUTF16 decodes little-endian UTF-16 bytes to a Go string.
func decodeUTF16(b []byte) string {
	n := len(b) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u))
}

// ---- non-resident data reads ----

// readRuns reads logical bytes [0,size) from a runlist. Sparse runs
// yield zeroes. Clusters are read relative to partOffset.
func (r *realNTFS) readRuns(runs []dataRun, size uint64) ([]byte, error) {
	return r.readRunsOpt(runs, size, true)
}

// backed reports whether the n bytes at absolute offset abs exist in the
// image. It reads the last one: the image either has it or the run is lying,
// and it costs one ReadAt whatever the size of the run. A reader that reports
// (0, nil) or io.EOF for a position past its end both fail the test, because
// the byte did not arrive.
func (r *realNTFS) backed(abs, n int64) bool {
	if n <= 0 {
		return true
	}
	last, ok := addCheck(abs, n-1)
	if !ok {
		return false
	}
	var b [1]byte
	m, _ := r.f.ReadAt(b[:], last)
	return m == 1
}

// checkRunsBacked is the structural bound on a read of want bytes from runs:
// every allocated (non-sparse) span that the read touches must lie inside the
// image, so the buffer is never bigger than bytes the image holds plus the
// sparse holes, and a sparse hole is refused outright unless allowSparse. It
// runs before the buffer is allocated.
func (r *realNTFS) checkRunsBacked(runs []dataRun, want int64, allowSparse bool) error {
	cs := r.boot.clusterSize()
	var pos int64
	for _, run := range runs {
		if pos >= want {
			break
		}
		runBytes, ok := mulCheck(run.lengthClusters, cs)
		if !ok {
			return fmt.Errorf("ntfs: run byte count overflow")
		}
		span := runBytes
		if span > want-pos {
			span = want - pos
		}
		if run.sparse {
			if !allowSparse {
				return fmt.Errorf("ntfs: sparse run in an attribute that cannot have holes")
			}
			pos += span
			continue
		}
		base, ok := mulCheck(run.startCluster, cs)
		if !ok {
			return fmt.Errorf("ntfs: run start overflow")
		}
		abs, ok := addCheck(base, r.partOffset)
		if !ok || abs < 0 {
			return fmt.Errorf("ntfs: run absolute offset overflow")
		}
		if !r.backed(abs, span) {
			return fmt.Errorf("ntfs: run of %d bytes at cluster %d lies past the end of the image", span, run.startCluster)
		}
		pos += span
	}
	return nil
}

// readRunsOpt is readRuns with the sparse policy chosen by the caller:
// $DATA may have holes, the metadata attributes (index allocation, attribute
// list, reparse point ...) may not.
func (r *realNTFS) readRunsOpt(runs []dataRun, size uint64, allowSparse bool) ([]byte, error) {
	cs := r.boot.clusterSize()
	// H1: bound the requested logical size by both the total capacity the
	// runlist can actually back AND an absolute ceiling, so an attacker's
	// uint64 realSize cannot OOM. Compute the runlist capacity with
	// overflow-safe arithmetic (H2/H3 already bound each run length).
	var capBytes int64
	for _, run := range runs {
		rb, ok := mulCheck(run.lengthClusters, cs)
		if !ok {
			return nil, fmt.Errorf("ntfs: run capacity overflow")
		}
		capBytes, ok = addCheck(capBytes, rb)
		if !ok {
			return nil, fmt.Errorf("ntfs: run capacity overflow")
		}
	}
	// The output is at most the smaller of the declared size and the
	// runlist capacity, and never more than maxDataSize.
	if size > uint64(math.MaxInt64) {
		return nil, fmt.Errorf("ntfs: data size %d too large", size)
	}
	want := int64(size)
	if want > capBytes {
		want = capBytes
	}
	if want > r.dataLimit() {
		return nil, fmt.Errorf("ntfs: data buffer: %w: size %d exceeds ceiling %d", safeio.ErrTooLarge, want, r.dataLimit())
	}
	if err := r.checkRunsBacked(runs, want, allowSparse); err != nil {
		return nil, err
	}
	out, err := safeio.MakeBytes(want, r.dataLimit())
	if err != nil {
		return nil, fmt.Errorf("ntfs: data buffer: %w", err)
	}
	var pos int64 // logical byte position in the output
	for _, run := range runs {
		if pos >= want {
			break
		}
		// H2: overflow-safe runlist cluster math.
		runBytes, ok := mulCheck(run.lengthClusters, cs)
		if !ok {
			return nil, fmt.Errorf("ntfs: run byte count overflow")
		}
		toCopy := runBytes
		if pos+toCopy > want {
			toCopy = want - pos
		}
		if run.sparse {
			// leave zeroes
			pos += toCopy
			continue
		}
		base, ok := mulCheck(run.startCluster, cs)
		if !ok {
			return nil, fmt.Errorf("ntfs: run start overflow")
		}
		abs, ok := addCheck(base, r.partOffset)
		if !ok || abs < 0 {
			return nil, fmt.Errorf("ntfs: run absolute offset overflow")
		}
		if _, err := r.f.ReadAt(out[pos:pos+toCopy], abs); err != nil && err != io.EOF {
			return nil, err
		}
		pos += toCopy
	}
	return out, nil
}

// readAttrData materialises the full logical content of one attribute,
// transparently handling resident storage, plain non-resident runlists,
// sparse holes (zero-filled by readRuns) and LZNT1-compressed non-resident
// data. It is the single funnel every content read goes through so that
// compression and sparseness are handled uniformly for the default $DATA,
// named streams (ADS) and metadata attributes alike.
func (r *realNTFS) readAttrData(a *attribute) ([]byte, error) {
	if !a.nonResident {
		return a.residentData, nil
	}
	// EFS-encrypted content cannot be materialised without the user's keys;
	// surface a clear error rather than returning ciphertext as if it were
	// the file's data.
	if a.flags&attrFlagEncrypted != 0 {
		return nil, fmt.Errorf("ntfs: encrypted ($EFS) data is not decodable without keys")
	}
	if a.isCompressed() && a.initSize < a.realSize {
		return r.readCompressedInit(a)
	}
	if a.isCompressed() {
		return r.readCompressedRuns(a.runs, a.realSize, a.compUnit)
	}
	// Only $DATA may have holes. A sparse $INDEX_ALLOCATION, $ATTRIBUTE_LIST or
	// $REPARSE_POINT is meaningless, and materialising it would turn a few bytes
	// of runlist into a buffer of zeros.
	b, err := r.readRunsOpt(a.runs, a.realSize, a.typeCode == attrData)
	clearUninit(b, a.initSize)
	return b, err
}

// attrBytes returns the content of the first unnamed attribute with the
// given type code, materialising a non-resident attribute from its
// runlist. ok is false when the record has no such attribute.
func (r *realNTFS) attrBytes(fr *fileRecord, typeCode uint32) ([]byte, bool, error) {
	for i := range fr.attrs {
		a := &fr.attrs[i]
		if a.typeCode != typeCode || a.name != "" {
			continue
		}
		b, err := r.readAttrData(a)
		if err != nil {
			return nil, true, err
		}
		return b, true, nil
	}
	return nil, false, nil
}

// dataBytes returns the bytes of the unnamed $DATA attribute of a FILE
// record, handling resident, non-resident, sparse and compressed storage.
func (r *realNTFS) dataBytes(fr *fileRecord) ([]byte, bool, error) {
	return r.attrBytes(fr, attrData)
}

// ---- $FILE_NAME ----

type fileNameAttr struct {
	parentRef uint64 // low 48 bits are the parent MFT record number
	// parentSeq is the sequence number half of the parent reference.
	parentSeq uint16
	name      string
	namespace byte
}

// parseFileName decodes a $FILE_NAME attribute body.
func parseFileName(b []byte) (fileNameAttr, error) {
	var fn fileNameAttr
	if len(b) < 0x42 {
		return fn, fmt.Errorf("ntfs: short $FILE_NAME")
	}
	rawParent := binary.LittleEndian.Uint64(b[0:])
	fn.parentRef = rawParent & 0x0000FFFFFFFFFFFF
	fn.parentSeq = uint16(rawParent >> 48)
	nameLen := int(b[0x40])
	fn.namespace = b[0x41]
	start := 0x42
	if start+nameLen*2 > len(b) {
		return fn, fmt.Errorf("ntfs: $FILE_NAME name out of range")
	}
	fn.name = decodeUTF16(b[start : start+nameLen*2])
	return fn, nil
}

// namespaceRank orders namespaces so the preferred long name wins
// (lower is better). Win32/WinDOS/POSIX outrank a pure DOS alias.
func namespaceRank(ns byte) int {
	switch ns {
	case fileNameNamespaceWin32, fileNameNamespaceWinDOS, fileNameNamespacePOSIX:
		return 0
	case fileNameNamespaceDOS:
		return 2
	default:
		return 1
	}
}

// namedIn reports whether one of the record's resident $FILE_NAME attributes
// places it under the directory (record number and sequence) with that name.
func (fr *fileRecord) namedIn(parentNo uint64, parentSeq uint16, name string) bool {
	for i := range fr.attrs {
		a := &fr.attrs[i]
		if a.typeCode != attrFileName || a.nonResident {
			continue
		}
		fn, err := parseFileName(a.residentData)
		if err != nil {
			continue
		}
		if fn.parentRef == parentNo && fn.parentSeq == parentSeq && fn.name == name {
			return true
		}
	}
	return false
}

// ---- directory index ----

// indexEntry is one parsed INDEX_ENTRY pointing at a child file.
type indexEntry struct {
	mftRef uint64
	// seq is the sequence number half of the on-disk reference (top 16 bits).
	seq    uint16
	name   string
	ns     byte
	isDir  bool
	isLink bool // reparse point whose tag is a symlink or junction
}

// listDirRecord enumerates the children of a directory FILE record by
// walking $INDEX_ROOT and, when present, $INDEX_ALLOCATION.
func (r *realNTFS) listDirRecord(fr *fileRecord) ([]indexEntry, error) {
	var entries []indexEntry

	// $INDEX_ROOT (0x90), always resident, named "$I30" for directories.
	var rootAttr *attribute
	for i := range fr.attrs {
		if fr.attrs[i].typeCode == attrIndexRoot {
			rootAttr = &fr.attrs[i]
			break
		}
	}
	if rootAttr == nil {
		return entries, nil
	}
	rb := rootAttr.residentData
	if len(rb) < 0x20 {
		return entries, fmt.Errorf("ntfs: short $INDEX_ROOT")
	}
	// INDEX_ROOT header is 0x10 bytes, then an INDEX_HEADER. The first
	// entry offset is relative to the start of the INDEX_HEADER (0x10).
	indexHeader := rb[0x10:]
	firstEntryOff := binary.LittleEndian.Uint32(indexHeader[0x00:])
	rootEntries, err := parseIndexEntriesAt(indexHeader, firstEntryOff)
	if err != nil {
		return entries, err
	}
	entries = append(entries, rootEntries...)

	// $INDEX_ALLOCATION (0xA0): non-resident INDX blocks holding the
	// rest of a large directory's entries.
	for i := range fr.attrs {
		if fr.attrs[i].typeCode != attrIndexAllocation {
			continue
		}
		a := &fr.attrs[i]
		raw, err := r.readRunsOpt(a.runs, a.realSize, false)
		if err != nil {
			return entries, err
		}
		clearUninit(raw, a.initSize) // a zeroed block has no INDX signature: skipped below
		blkSize := int(r.boot.indexRecordSize)
		if blkSize == 0 {
			blkSize = 4096
		}
		// C5: the INDX header read below dereferences blk[0:4] (magic),
		// blk[0x04:]/blk[0x06:] (USA words) and blk[0x18:]+4 (first-entry
		// offset). A small indexRecordSize (e.g. 4 or 8) would make those
		// reads OOB. Require a block large enough to hold the header.
		if blkSize < 0x1C {
			return entries, fmt.Errorf("ntfs: INDX block size %d too small", blkSize)
		}
		for off := 0; off+blkSize <= len(raw); off += blkSize {
			blk := raw[off : off+blkSize]
			if string(blk[0:4]) != "INDX" {
				continue
			}
			usaOff := binary.LittleEndian.Uint16(blk[0x04:])
			usaCnt := binary.LittleEndian.Uint16(blk[0x06:])
			if err := applyFixup(blk, usaOff, usaCnt); err != nil {
				return entries, fmt.Errorf("ntfs: INDX fixup: %w", err)
			}
			// INDX header: bytes 0x18 begin the INDEX_HEADER. Entry
			// offsets are relative to 0x18 (the blkSize>=0x1C check above
			// guarantees these four bytes are in range).
			ih := blk[0x18:]
			firstOff := binary.LittleEndian.Uint32(ih[0x00:])
			blkEntries, err := parseIndexEntriesAt(ih, firstOff)
			if err != nil {
				return entries, err
			}
			entries = append(entries, blkEntries...)
		}
	}
	return entries, nil
}

// parseIndexEntriesAt is parseIndexEntries for an on-disk uint32 first-entry
// offset. M17: the offset is compared in uint64 against the buffer before it
// becomes an int, so a value >= 2^31 cannot go negative on a 32-bit build and
// index buf[off:] out of range. An offset past the buffer is an error, as it is
// in ntfs-3g (ntfs_index_entry_inconsistent) and Linux ntfs3 (hdr_first_de).
func parseIndexEntriesAt(buf []byte, firstOff uint32) ([]indexEntry, error) {
	if uint64(firstOff) > uint64(len(buf)) {
		return nil, fmt.Errorf("ntfs: index first-entry offset %d beyond %d-byte index", firstOff, len(buf))
	}
	return parseIndexEntries(buf, int(firstOff))
}

// parseIndexEntries walks a run of INDEX_ENTRY structures starting at
// firstOff within buf (buf begins at an INDEX_HEADER).
func parseIndexEntries(buf []byte, firstOff int) ([]indexEntry, error) {
	var out []indexEntry
	off := firstOff
	for off+0x10 <= len(buf) {
		rawRef := binary.LittleEndian.Uint64(buf[off:])
		mftRef := rawRef & 0x0000FFFFFFFFFFFF
		entryLen := int(binary.LittleEndian.Uint16(buf[off+0x08:]))
		keyLen := int(binary.LittleEndian.Uint16(buf[off+0x0A:]))
		flags := binary.LittleEndian.Uint16(buf[off+0x0C:])
		if flags&indexEntryLast != 0 {
			break
		}
		// An entry is at least its 0x10-byte header and ends inside the
		// buffer, and its key lies inside it (Linux ntfs3 hdr_find_e:
		// "e_size < sizeof(struct NTFS_DE) || off + e_size > end" and
		// "e_key_len > e->size - sizeof(struct NTFS_DE)"). Without that, a
		// 1..15-byte entryLen walks the buffer almost byte by byte and every
		// step decodes an overlapping key: input-sized work, output ~160x larger.
		if entryLen < 0x10 || off+entryLen > len(buf) {
			break
		}
		// The key is a $FILE_NAME structure starting at off+0x10.
		if keyLen >= 0x42 && keyLen <= entryLen-0x10 {
			fn, err := parseFileName(buf[off+0x10 : off+0x10+keyLen])
			if err == nil {
				// FILE_NAME flags at +0x38 hold the FILE_ATTRIBUTE bits;
				// bit 0x10000000 marks a directory.
				fileAttr := binary.LittleEndian.Uint32(buf[off+0x10+0x38:])
				// FILE_ATTRIBUTE_REPARSE_POINT (0x400): the field at +0x3C
				// then holds the reparse tag.
				isLink := fileAttr&0x400 != 0 &&
					isLinkTag(binary.LittleEndian.Uint32(buf[off+0x10+0x3C:]))
				out = append(out, indexEntry{
					mftRef: mftRef,
					seq:    uint16(rawRef >> 48),
					name:   fn.name,
					ns:     fn.namespace,
					isDir:  fileAttr&0x10000000 != 0,
					isLink: isLink,
				})
			}
		}
		off += entryLen
	}
	return out, nil
}

// ---- path resolution ----

// resolvePath walks an absolute path from the root directory (record 5)
// and returns the target's MFT record number plus its FILE record.
func (r *realNTFS) resolvePath(p string) (uint64, *fileRecord, error) {
	return r.resolve(p, false)
}

// resolve is resolvePath; strict adds the checks a caller that WRITES through
// the result needs: every directory entry's sequence number must equal its
// record's (ErrStaleReference), and no path may descend into a metadata
// directory other than the root, such as $Extend (ErrSystemFile).
func (r *realNTFS) resolve(p string, strict bool) (uint64, *fileRecord, error) {
	p = normalizePath(p)
	curNo := uint64(mftRecordRoot)
	cur, err := r.readFileRecord(curNo)
	if err != nil {
		return 0, nil, err
	}
	if p == "/" {
		return curNo, cur, nil
	}
	for _, comp := range strings.Split(strings.Trim(p, "/"), "/") {
		if comp == "" {
			continue
		}
		entries, err := r.listDirRecord(cur)
		if err != nil {
			return 0, nil, err
		}
		if strict && curNo < firstUserRecord && curNo != mftRecordRoot {
			return 0, nil, fmt.Errorf("%w: %q lies under MFT record %d", ErrSystemFile, p, curNo)
		}
		var nextNo uint64
		var nextSeq uint16
		var nextName string
		found := false
		for _, e := range entries {
			if e.name == comp {
				nextNo, nextSeq, nextName = e.mftRef, e.seq, e.name
				found = true
				break
			}
		}
		if !found {
			// NTFS lookups are case-insensitive through $UpCase; an exact
			// match above wins (POSIX-namespace names may differ only by case).
			for _, e := range entries {
				if e.name != "." && e.name != "" && r.namesEqual(e.name, comp) {
					nextNo, nextSeq, nextName = e.mftRef, e.seq, e.name
					found = true
					break
				}
			}
		}
		if !found {
			return 0, nil, fmt.Errorf("ntfs: %q not found: %w", p, iofs.ErrNotExist)
		}
		parentNo, parentSeq := curNo, cur.seq
		curNo = nextNo
		cur, err = r.readFileRecord(curNo)
		if err != nil {
			return 0, nil, err
		}
		if strict && cur.seq != nextSeq {
			return 0, nil, fmt.Errorf("%w: %q refers to record %d with sequence %d, the record has %d",
				ErrStaleReference, p, curNo, nextSeq, cur.seq)
		}
		// Back-check: the record must itself say it is called nextName inside
		// the directory just left. This refuses an entry left in a freed index
		// block (the record was renamed or moved since), an entry cross-linked
		// to another directory's file, and a user directory naming a metadata
		// record such as $UsnJrnl, whose parent is $Extend.
		if strict && !cur.namedIn(parentNo, parentSeq, nextName) {
			return 0, nil, fmt.Errorf("%w: record %d is not named %q in directory record %d",
				ErrStaleReference, curNo, nextName, parentNo)
		}
	}
	return curNo, cur, nil
}

// ---- filesystem.Filesystem (read side) ----

func (r *realNTFS) Close() error { return r.f.Close() }

func (r *realNTFS) ReadFile(p string) ([]byte, error) {
	_, fr, err := r.resolvePath(p)
	if err != nil {
		return nil, err
	}
	if fr.isDir() {
		return nil, fmt.Errorf("ntfs: %q is a directory", p)
	}
	data, ok, err := r.dataBytes(fr)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("ntfs: %q has no $DATA", p)
	}
	return data, nil
}

func (r *realNTFS) ListDir(p string) ([]filesystem.DirEntry, error) {
	_, fr, err := r.resolvePath(p)
	if err != nil {
		return nil, err
	}
	if !fr.isDir() {
		return nil, fmt.Errorf("ntfs: %q is not a directory", p)
	}
	entries, err := r.listDirRecord(fr)
	if err != nil {
		return nil, err
	}
	// Deduplicate by name (a file may appear once per namespace) keeping
	// the preferred long name, and skip the "." self entry.
	byName := map[string]indexEntry{}
	for _, e := range entries {
		if e.name == "." || e.name == "" {
			continue
		}
		prev, ok := byName[e.name]
		if !ok || namespaceRank(e.ns) < namespaceRank(prev.ns) {
			byName[e.name] = e
		}
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]filesystem.DirEntry, 0, len(names))
	for _, n := range names {
		e := byName[n]
		ft := uint8(8) // regular file
		if e.isDir {
			ft = 2 // directory
		}
		if e.isLink {
			ft = 7 // symlink / junction (EXT2_FT_SYMLINK, as the interface uses)
		}
		out = append(out, filesystem.NewDirEntry(e.mftRef, n, ft))
	}
	return out, nil
}

func (r *realNTFS) Stat(p string) (filesystem.Stat, error) {
	recNo, fr, err := r.resolvePath(p)
	if err != nil {
		return nil, err
	}
	// A symlink or junction is reported as a link (S_IFLNK) even though a
	// junction also carries the directory flag, so a walker does not follow it
	// blindly into a loop.
	if _, ok := linkTag(fr); ok {
		return filesystem.NewStat(0o120777, 0, recNo), nil
	}
	if fr.isDir() {
		return filesystem.NewStat(0o040755, 0, recNo), nil
	}
	var size uint64
	for _, a := range fr.attrs {
		if a.typeCode == attrData && a.name == "" {
			size = a.realSize
			break
		}
	}
	return filesystem.NewStat(0o100644, size, recNo), nil
}

// ReadLink returns the target of a symbolic link or directory junction.
// On NTFS both are stored as a $REPARSE_POINT attribute (type 0xC0) whose
// body is a REPARSE_DATA_BUFFER; ReadLink parses the buffer and returns
// the human-readable print name of the target (falling back to the
// substitute name when the print name is empty). It errors when the path
// is not a reparse point or carries a reparse tag that names no target.
func (r *realNTFS) ReadLink(p string) (string, error) {
	_, fr, err := r.resolvePath(p)
	if err != nil {
		return "", err
	}
	body, ok, err := r.attrBytes(fr, attrReparsePoint)
	if err != nil {
		return "", err
	}
	if ok {
		target, ok, err := parseReparseTarget(body)
		if err != nil {
			return "", err
		}
		if !ok {
			return "", fmt.Errorf("ntfs: %q has an unsupported reparse tag", p)
		}
		return target, nil
	}
	// No $REPARSE_POINT: fall back to the ntfs-3g / Services-for-Unix
	// "IntxLNK" convention, where a symlink is a plain file whose $DATA
	// begins with the 8-byte marker followed by the UTF-16LE target.
	if target, ok, err := r.intxLinkTarget(fr); err != nil {
		return "", err
	} else if ok {
		return target, nil
	}
	return "", fmt.Errorf("ntfs: %q is not a symlink", p)
}

// parseReparseTarget decodes a REPARSE_DATA_BUFFER and returns the target
// path for the two path-naming tags (symlink and mount point). ok is false
// for any other (recognised-but-non-path) reparse tag; a malformed buffer
// returns an error.
func parseReparseTarget(body []byte) (string, bool, error) {
	if len(body) < reparseHeaderLen {
		return "", false, fmt.Errorf("ntfs: short reparse point")
	}
	tag := binary.LittleEndian.Uint32(body[0:])
	// ReparseDataLength counts the payload bytes after the 8-byte header.
	dataLen := int(binary.LittleEndian.Uint16(body[4:]))
	payload, err := safeio.Slice(body, reparseHeaderLen, dataLen)
	if err != nil {
		// A producer that under- or over-reports ReparseDataLength should
		// not defeat parsing: fall back to whatever follows the header.
		payload = body[reparseHeaderLen:]
	}
	switch tag {
	case reparseTagSymlink:
		return parseReparseNames(payload, symlinkPathBufOff)
	case reparseTagMountPoint:
		return parseReparseNames(payload, mountPointPathBufOff)
	default:
		return "", false, nil
	}
}

// parseReparseNames extracts the target path from a symlink/mount-point
// reparse payload. The payload opens with four 2-byte fields
// (SubstituteNameOffset, SubstituteNameLength, PrintNameOffset,
// PrintNameLength), each an offset/length into the trailing PathBuffer
// that begins at pathBufOff. The print name is preferred; the substitute
// name (with its "\??\" device prefix stripped) is the fallback.
func parseReparseNames(payload []byte, pathBufOff int) (string, bool, error) {
	if len(payload) < 8 || pathBufOff > len(payload) {
		return "", false, fmt.Errorf("ntfs: short reparse buffer")
	}
	subOff := int(binary.LittleEndian.Uint16(payload[0:]))
	subLen := int(binary.LittleEndian.Uint16(payload[2:]))
	printOff := int(binary.LittleEndian.Uint16(payload[4:]))
	printLen := int(binary.LittleEndian.Uint16(payload[6:]))
	pathBuf := payload[pathBufOff:]
	name := func(off, ln int) (string, bool) {
		s, err := safeio.Slice(pathBuf, off, ln)
		if err != nil {
			return "", false
		}
		return decodeUTF16(s), true
	}
	if printLen > 0 {
		if s, ok := name(printOff, printLen); ok {
			return s, true, nil
		}
	}
	if subLen > 0 {
		if s, ok := name(subOff, subLen); ok {
			return stripNTNamespacePrefix(s), true, nil
		}
	}
	return "", false, fmt.Errorf("ntfs: reparse point has no target name")
}

// stripNTNamespacePrefix removes the NT object-namespace prefix ("\??\",
// optionally "\??\UNC\") that decorates a reparse substitute name, leaving
// the plain path a caller expects. A print name never carries this prefix,
// so it is only applied on the substitute-name fallback path.
func stripNTNamespacePrefix(s string) string {
	if rest, ok := strings.CutPrefix(s, `\??\UNC\`); ok {
		return `\\` + rest
	}
	if rest, ok := strings.CutPrefix(s, `\??\`); ok {
		return rest
	}
	return s
}

// ---- mutating methods: read-only foundation ----

// Each refusal below is a typed *ReadOnlyError (errors.Is ErrReadOnlyVolume),
// a deliberate and documented decision per write group, not an oversight:
//
//   - WriteFile, MkDir, DeleteFile, DeleteDir, Rename, Symlink: need an MFT
//     record allocator, $Bitmap updates, index insert/remove with B+-tree
//     split/merge, and $LogFile-consistent ordering. Refused.
//   - SetLabel: rewrites $Volume's $VOLUME_NAME (a resident attribute that may
//     need to grow the record). Refused.
//   - Grow, Shrink, Resize: rewrite the boot sector, $Bitmap and $MFTMirr.
//     Refused.
//   - Compact: has no meaning for real NTFS (NTFSIMG1 in-image compaction).
//     Refused.
func (r *realNTFS) WriteFile(p string, data []byte, perm os.FileMode) error {
	return readOnly("WriteFile")
}
func (r *realNTFS) MkDir(p string, perm os.FileMode) error { return readOnly("MkDir") }
func (r *realNTFS) DeleteFile(p string) error              { return readOnly("DeleteFile") }
func (r *realNTFS) DeleteDir(p string) error               { return readOnly("DeleteDir") }
func (r *realNTFS) Rename(oldPath, newPath string) error   { return readOnly("Rename") }
func (r *realNTFS) Symlink(target, linkPath string) error  { return readOnly("Symlink") }
func (r *realNTFS) SetLabel(label string) error            { return readOnly("SetLabel") }
func (r *realNTFS) Grow(newSizeBytes int64) error          { return readOnly("Grow") }
func (r *realNTFS) Shrink(newSizeBytes int64) error        { return readOnly("Shrink") }
func (r *realNTFS) Resize(newSizeBytes int64) error        { return readOnly("Resize") }
func (r *realNTFS) Compact() error                         { return readOnly("Compact") }

// FragmentationStats / Layout are NTFSIMG1-specific concepts; the real
// reader reports empties rather than fabricating numbers.
func (r *realNTFS) FragmentationStats() (files int, used uint64, freeExtents int, totalFree uint64, largestFree uint64) {
	return 0, 0, 0, 0, 0
}

func (r *realNTFS) Layout() []FileLayout { return nil }

// Label reads the volume label from the $VOLUME_NAME attribute of the
// $Volume metadata file (MFT record 3). An empty string means no label.
func (r *realNTFS) Label() string {
	fr, err := r.readFileRecord(3)
	if err != nil {
		return ""
	}
	const attrVolumeName = 0x60
	for _, a := range fr.attrs {
		if a.typeCode == attrVolumeName && !a.nonResident {
			return decodeUTF16(a.residentData)
		}
	}
	return ""
}
