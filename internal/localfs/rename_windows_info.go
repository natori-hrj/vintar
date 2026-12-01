package localfs

import (
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"unicode/utf16"
)

// encodeWindowsFileRenameInfo serializes a Windows NT FILE_RENAME_INFORMATION
// struct with ReplaceIfExists = 0 (no-replace) anchored to rootHandle.
//
// Layout (ntifs.h):
//
//	struct FILE_RENAME_INFORMATION {
//	    BOOLEAN ReplaceIfExists; // offset 0 (0 = do not replace)
//	    // padding to ptrSize
//	    HANDLE  RootDirectory;   // offset ptrSize
//	    ULONG   FileNameLength;  // offset 2*ptrSize (bytes, excluding NUL)
//	    WCHAR   FileName[1];     // offset 2*ptrSize + 4 (UTF-16LE)
//	};
func encodeWindowsFileRenameInfo(rootHandle uint64, newName string, ptrSize int) ([]byte, error) {
	if ptrSize != 4 && ptrSize != 8 {
		return nil, errors.New("unsupported Windows pointer size")
	}
	if newName == "" || strings.ContainsRune(newName, 0) {
		return nil, errPath
	}
	encoded := utf16.Encode([]rune(newName))
	nameBytes := uint64(len(encoded)) * 2
	headerSize := 2*ptrSize + 4
	if nameBytes == 0 || nameBytes > uint64(^uint32(0)) || nameBytes > uint64(math.MaxInt-headerSize-ptrSize) {
		return nil, errPath
	}

	total := headerSize + int(nameBytes)
	// Ensure buffer is at least sizeof(FILE_RENAME_INFORMATION) (3*ptrSize)
	// and aligned to ptrSize.
	minSize := 3 * ptrSize
	if total < minSize {
		total = minSize
	}
	if rem := total % ptrSize; rem != 0 {
		total += ptrSize - rem
	}

	buf := make([]byte, total)
	buf[0] = 0 // ReplaceIfExists = FALSE (atomic no-replace)
	if ptrSize == 8 {
		binary.LittleEndian.PutUint64(buf[ptrSize:2*ptrSize], rootHandle)
	} else {
		binary.LittleEndian.PutUint32(buf[ptrSize:2*ptrSize], uint32(rootHandle))
	}
	binary.LittleEndian.PutUint32(buf[2*ptrSize:headerSize], uint32(nameBytes))
	for i, codeUnit := range encoded {
		off := headerSize + i*2
		binary.LittleEndian.PutUint16(buf[off:off+2], codeUnit)
	}
	return buf, nil
}
