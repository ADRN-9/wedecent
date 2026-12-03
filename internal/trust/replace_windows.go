//go:build windows

package trust

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32ReplaceStore = syscall.NewLazyDLL("kernel32.dll")
	procReplaceFileW     = kernel32ReplaceStore.NewProc("ReplaceFileW")
)

func replaceStoreFile(source, destination string) error {
	sourceInfo, err := os.Lstat(source)
	if err != nil {
		return fmt.Errorf("stat temporary trust store: %w", err)
	}
	if !sourceInfo.Mode().IsRegular() || sourceInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("temporary trust store is not a regular file")
	}

	destinationInfo, statErr := os.Lstat(destination)
	if statErr == nil {
		if !destinationInfo.Mode().IsRegular() || destinationInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("trust store destination is not a regular file")
		}
		dst, err := windows.UTF16PtrFromString(destination)
		if err != nil {
			return err
		}
		src, err := windows.UTF16PtrFromString(source)
		if err != nil {
			return err
		}
		// ReplaceFileW keeps the old destination intact if replacement fails.
		// Never emulate replacement with remove-then-rename.
		result, _, callErr := procReplaceFileW.Call(
			uintptr(unsafe.Pointer(dst)),
			uintptr(unsafe.Pointer(src)),
			0,
			0,
			0,
			0,
		)
		runtime.KeepAlive(dst)
		runtime.KeepAlive(src)
		if result == 0 {
			if callErr != syscall.Errno(0) {
				return fmt.Errorf("atomically replace trust store: %w", callErr)
			}
			return fmt.Errorf("atomically replace trust store failed")
		}
		return nil
	}
	if !os.IsNotExist(statErr) {
		return fmt.Errorf("stat trust store destination: %w", statErr)
	}

	src, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(src, dst, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return fmt.Errorf("publish new trust store: %w", err)
	}
	return nil
}
