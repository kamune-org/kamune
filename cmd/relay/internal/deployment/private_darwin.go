package deployment

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Mode bits alone don't rule out inherited ACL access. Darwin's
// fgetattrlist returns a length and an attrreference_t (offset, length)
// for ATTR_CMN_EXTENDED_SECURITY. Require an empty security attribute.
func noACL(f *os.File) bool {
	defer runtime.KeepAlive(f)
	fd := f.Fd()
	attrs := unix.Attrlist{
		Bitmapcount: unix.ATTR_BIT_MAP_COUNT,
		Commonattr:  unix.ATTR_CMN_EXTENDED_SECURITY,
	}
	var result [3]uint32
	_, _, errno := syscall.Syscall6(syscall.SYS_FGETATTRLIST, fd,
		uintptr(unsafe.Pointer(&attrs)), uintptr(unsafe.Pointer(&result)),
		unsafe.Sizeof(result), unix.FSOPT_REPORT_FULLSIZE, 0)
	return errno == 0 && result[0] == 12 && result[2] == 0
}
