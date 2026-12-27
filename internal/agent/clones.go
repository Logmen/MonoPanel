package agent

import (
	"math/bits"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Clones: files that share their blocks (cp --reflink, FICLONERANGE), on XFS
// and Btrfs. Each has all of them in st_blocks, and takes nothing of the disk
// but the first. Where the blocks of a file lie the file system tells
// (FS_IOC_FIEMAP), and which of them are shared — with whom it does not: a
// snapshot of the whole system shares every block of every file, each of which
// is there once all the same. So the shared ones are held against those of
// the files seen before.

// sharedBlocks are the shared blocks of a file system that were seen: a bit
// for each 4 KiB, 128 MiB in a piece.
type sharedBlocks map[uint64]*[1 << (pieceBits - 6)]uint64

const (
	blockShift = 12
	pieceBits  = 15
	// sharedPieces bounds what is remembered, at 4 KiB of memory for each
	// 128 MiB of the disk; what lies in one more counts as seen before.
	sharedPieces = 50_000
	// cloneExtents is how many pieces of one file are looked at. What comes
	// after them is taken for more of the same.
	cloneExtents = 1 << 18
)

// again marks n bytes of the disk from at on, and returns how many of them
// were marked before, in whole blocks.
func (b sharedBlocks) again(at, n uint64) (seen int64) {
	for first, end := at>>blockShift, (at+n+1<<blockShift-1)>>blockShift; first < end; {
		stop := min(end, (first>>pieceBits+1)<<pieceBits)
		piece := b[first>>pieceBits]
		if piece == nil {
			if len(b) >= sharedPieces {
				seen += int64(stop-first) << blockShift
				first = stop
				continue
			}
			piece = new([1 << (pieceBits - 6)]uint64)
			b[first>>pieceBits] = piece
		}
		for first < stop {
			word, from := (first&(1<<pieceBits-1))>>6, first&63
			k := min(64-from, stop-first)
			mask := ^uint64(0) >> (64 - k) << from
			seen += int64(bits.OnesCount64(piece[word]&mask)) << blockShift
			piece[word] |= mask
			first += k
		}
	}
	return seen
}

// The interface of FS_IOC_FIEMAP (linux/fiemap.h), which x/sys/unix does not
// have.
const (
	fsIocFiemap = 0xC020660B

	extentLast    = 0x1
	extentNowhere = 0x2 | 0x4 | 0x200 // not on the disk yet, or in the inode
	extentEncoded = 0x8               // compressed: its length is the file's
	extentShared  = 0x2000
)

type fiemapExtent struct {
	logical, physical, length uint64
	_                         [2]uint64
	flags                     uint32
	_                         [3]uint32
}

type fiemap struct {
	start, length        uint64
	flags, mapped, count uint32
	_                    uint32
	extents              [256]fiemapExtent
}

// shared is how much of the file of that size the files seen before have on
// the disk already, and marks what they have not. It stops at limit.
func (b sharedBlocks) shared(fd int, size, limit int64) (seen int64) {
	some := false
	m := new(fiemap)
	for n, at := 0, uint64(0); at < uint64(size); {
		m.start, m.length, m.flags, m.mapped, m.count = at, uint64(size)-at, 0, 0, uint32(len(m.extents))
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocFiemap, uintptr(unsafe.Pointer(m))); errno != 0 || m.mapped == 0 {
			return seen
		}
		for _, e := range m.extents[:m.mapped] {
			if at = e.logical + e.length; e.flags&extentShared != 0 && e.flags&extentNowhere == 0 {
				some = true
				if e.flags&extentEncoded == 0 {
					seen += b.again(e.physical, e.length)
				} else if b.again(e.physical, 1) > 0 {
					seen += int64(e.length)
				}
			}
			if e.flags&extentLast != 0 || seen > limit {
				return seen
			}
		}
		if n += int(m.mapped); n >= cloneExtents {
			if some {
				seen += max(size-int64(at), 0)
			}
			return seen
		}
	}
	return seen
}

// sharesBlocks says whether files of the file system fd lies on can share
// their blocks.
func sharesBlocks(fd int) bool {
	var st unix.Statfs_t
	if unix.Fstatfs(fd, &st) != nil {
		return false
	}
	switch uint32(st.Type) {
	case unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.OCFS2_SUPER_MAGIC, bcachefsMagic:
		return true
	}
	return false
}

const bcachefsMagic = 0xca451a4e
