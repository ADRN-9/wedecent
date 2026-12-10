//go:build windows

package trust

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32ReplaceStore = syscall.NewLazyDLL("kernel32.dll")
	procReplaceFileW     = kernel32ReplaceStore.NewProc("ReplaceFileW")
	replaceFileWCall     = func(dst, src *uint16) (uintptr, error) {
		result, _, callErr := procReplaceFileW.Call(
			uintptr(unsafe.Pointer(dst)),
			uintptr(unsafe.Pointer(src)),
			0,
			0,
			0,
			0,
		)
		return result, callErr
	}
)

func readStoreFile(path string) ([]byte, error) {
	dirHandle, err := openSecureStateDir(filepath.Dir(path), false, nil)
	if err != nil {
		if errors.Is(err, windows.ERROR_PATH_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	defer windows.CloseHandle(dirHandle)

	handle, err := openWindowsRelativeFile(
		dirHandle,
		filepath.Base(path),
		windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	info := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	size := uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		info.NumberOfLinks != 1 || size == 0 || size > maxStoreSize {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("trust store must be a bounded, single-link regular file")
	}
	if err := verifyWindowsACL(handle, nil); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("trust store owner or exact DACL is invalid: %w", err)
	}
	file := os.NewFile(uintptr(handle), path)
	if file == nil {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("wrap trust store handle")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxStoreSize+1))
	closeErr := file.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(data) == 0 || len(data) > maxStoreSize {
		return nil, fmt.Errorf("trust store has an invalid size")
	}
	return data, nil
}

func replaceStoreFile(source, destination string) error {
	sourceDir := filepath.Clean(filepath.Dir(source))
	destinationDir := filepath.Clean(filepath.Dir(destination))
	if !strings.EqualFold(sourceDir, destinationDir) {
		return fmt.Errorf("trust store replacement source and destination must share one directory")
	}

	// Hold and validate the state directory throughout publication. The
	// directory's exact ACL prevents untrusted users from substituting names.
	dirHandle, err := openSecureStateDir(destinationDir, false, nil)
	if err != nil {
		return fmt.Errorf("open protected trust-store directory: %w", err)
	}
	defer windows.CloseHandle(dirHandle)

	parentBefore := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(dirHandle, &parentBefore); err != nil {
		return fmt.Errorf("read trust-store directory identity: %w", err)
	}
	if parentBefore.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		parentBefore.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("trust-store parent is not a plain directory")
	}

	sourceHandle, err := openWindowsPath(
		source,
		windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
	)
	if err != nil {
		return fmt.Errorf("open temporary trust store: %w", err)
	}
	defer windows.CloseHandle(sourceHandle)
	sourceInfo := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(sourceHandle, &sourceInfo); err != nil {
		return fmt.Errorf("read temporary trust store identity: %w", err)
	}
	if sourceInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		sourceInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		sourceInfo.NumberOfLinks != 1 {
		return fmt.Errorf("temporary trust store must be a single-link regular file")
	}
	if err := applyPrivateWindowsACL(sourceHandle, nil); err != nil {
		return fmt.Errorf("secure temporary trust store ACL: %w", err)
	}
	if err := verifyWindowsACL(sourceHandle, nil); err != nil {
		return fmt.Errorf("temporary trust store ACL is not the exact service-state contract: %w", err)
	}

	destinationHandle, destinationErr := openWindowsPath(
		destination,
		windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
	)
	destinationExists := destinationErr == nil
	if destinationExists {
		defer windows.CloseHandle(destinationHandle)
		destinationInfo := windows.ByHandleFileInformation{}
		if err := windows.GetFileInformationByHandle(destinationHandle, &destinationInfo); err != nil {
			return fmt.Errorf("read existing trust store identity: %w", err)
		}
		if destinationInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
			destinationInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
			destinationInfo.NumberOfLinks != 1 {
			return fmt.Errorf("existing trust store must be a single-link regular file")
		}
		if err := verifyWindowsACL(destinationHandle, nil); err != nil {
			return fmt.Errorf("existing trust store owner or exact DACL is invalid: %w", err)
		}

		dst, err := windows.UTF16PtrFromString(destination)
		if err != nil {
			return err
		}
		src, err := windows.UTF16PtrFromString(source)
		if err != nil {
			return err
		}
		result, callErr := replaceFileWCall(dst, src)
		runtime.KeepAlive(dst)
		runtime.KeepAlive(src)
		if result == 0 {
			if callErr == syscall.Errno(0) {
				callErr = syscall.EINVAL
			}
			// ReplaceFileW failure does not guarantee that the old destination
			// remains in place. Force the caller to reconcile the actual file.
			return &storePublicationError{
				state: storePublicationUnknown,
				err:   fmt.Errorf("ReplaceFileW returned failure with publication state unknown: %w", callErr),
			}
		}
	} else {
		if destinationErr != windows.ERROR_FILE_NOT_FOUND &&
			destinationErr != windows.ERROR_PATH_NOT_FOUND {
			return fmt.Errorf("open existing trust store for ACL verification: %w", destinationErr)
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
			return &storePublicationError{
				state: storePublicationUnknown,
				err:   fmt.Errorf("publish new trust store with state unknown: %w", err),
			}
		}
	}

	parentAfter := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(dirHandle, &parentAfter); err != nil {
		return &storePublicationError{
			state: storePublished,
			err:   fmt.Errorf("trust store is visible but parent identity verification failed: %w", err),
		}
	}
	if parentBefore.VolumeSerialNumber != parentAfter.VolumeSerialNumber ||
		parentBefore.FileIndexHigh != parentAfter.FileIndexHigh ||
		parentBefore.FileIndexLow != parentAfter.FileIndexLow {
		return &storePublicationError{
			state: storePublished,
			err:   fmt.Errorf("trust store is visible but parent directory identity changed during publication"),
		}
	}

	publishedHandle, err := openWindowsPath(
		destination,
		windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
	)
	if err != nil {
		return &storePublicationError{
			state: storePublished,
			err:   fmt.Errorf("trust store is visible but published file cannot be reopened: %w", err),
		}
	}
	defer windows.CloseHandle(publishedHandle)
	publishedInfo := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(publishedHandle, &publishedInfo); err != nil {
		return &storePublicationError{
			state: storePublished,
			err:   fmt.Errorf("trust store is visible but published file identity cannot be read: %w", err),
		}
	}
	if publishedInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 ||
		publishedInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		publishedInfo.NumberOfLinks != 1 {
		return &storePublicationError{
			state: storePublished,
			err:   fmt.Errorf("trust store is visible but published file type or link count is invalid"),
		}
	}
	if err := verifyWindowsACL(publishedHandle, nil); err != nil {
		return &storePublicationError{
			state: storePublished,
			err:   fmt.Errorf("trust store is visible but resulting owner or exact DACL is invalid: %w", err),
		}
	}
	return nil
}
