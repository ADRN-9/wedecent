//go:build windows

package scmbroker

import (
	"fmt"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type knownFolderGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

var (
	shell32KnownFolder           = syscall.NewLazyDLL("shell32.dll")
	procSHGetKnownFolderPath     = shell32KnownFolder.NewProc("SHGetKnownFolderPath")
	ole32KnownFolder             = syscall.NewLazyDLL("ole32.dll")
	procCoTaskMemFreeKnownFolder = ole32KnownFolder.NewProc("CoTaskMemFree")
)

var (
	folderProgramFiles = knownFolderGUID{0x905e63b6, 0xc1bf, 0x494e, [8]byte{0xb2, 0x9c, 0x65, 0xb7, 0x32, 0xd3, 0x21, 0x2a}}
	folderProgramData  = knownFolderGUID{0x62ab5d82, 0xfdc1, 0x4dc3, [8]byte{0xa9, 0xdd, 0x07, 0x0d, 0x1d, 0x49, 0x5d, 0x97}}
)

func knownFolderPath(folder *knownFolderGUID) (string, error) {
	var path *uint16
	result, _, _ := procSHGetKnownFolderPath.Call(
		uintptr(unsafe.Pointer(folder)), 0, 0, uintptr(unsafe.Pointer(&path)),
	)
	if result != 0 {
		return "", fmt.Errorf("resolve Windows known folder: %w", syscall.Errno(result))
	}
	if path == nil {
		return "", fmt.Errorf("Windows known folder returned a null path")
	}
	defer procCoTaskMemFreeKnownFolder.Call(uintptr(unsafe.Pointer(path)))
	value := windows.UTF16PtrToString(path)
	if value == "" || !filepath.IsAbs(value) {
		return "", fmt.Errorf("Windows known folder returned an invalid absolute path")
	}
	return filepath.Clean(value), nil
}

func programFilesPath() (string, error) {
	return knownFolderPath(&folderProgramFiles)
}

func programDataPath() (string, error) {
	return knownFolderPath(&folderProgramData)
}
