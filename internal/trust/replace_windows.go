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
	sourceHandle, err := openWindowsPath(source, windows.FILE_READ_ATTRIBUTES|windows.WRITE_DAC|windows.WRITE_OWNER, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL)
	if err != nil {
		return fmt.Errorf("open temporary trust store for ACL verification: %w", err)
	}
	sourceHandleInfo := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(sourceHandle, &sourceHandleInfo); err != nil {
		_ = windows.CloseHandle(sourceHandle)
		return err
	}
	if sourceHandleInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || sourceHandleInfo.NumberOfLinks != 1 {
		_ = windows.CloseHandle(sourceHandle)
		return fmt.Errorf("temporary trust store must be a single-link regular file")
	}
	if err := applyPrivateWindowsACL(sourceHandle, nil); err != nil {
		_ = windows.CloseHandle(sourceHandle)
		return fmt.Errorf("protect temporary trust store: %w", err)
	}
	if err := verifyWindowsACL(sourceHandle, nil); err != nil {
		_ = windows.CloseHandle(sourceHandle)
		return fmt.Errorf("verify temporary trust store ACL: %w", err)
	}
	if err := windows.CloseHandle(sourceHandle); err != nil {
		return err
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
