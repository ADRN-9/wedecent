//go:build windows

package winservice

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// validateStateTreeNoHardLinks rejects reparse points and files with aliases
// before recursive ACL changes can affect paths outside the state tree.
func validateStateTreeNoHardLinks(root string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("state tree contains a symbolic link or reparse point: %s", path)
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("inspect state tree entry %s: %w", path, err)
		}
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return err
		}
		flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
		if info.IsDir() {
			flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
		}
		handle, err := windows.CreateFile(
			name,
			windows.FILE_READ_ATTRIBUTES,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil,
			windows.OPEN_EXISTING,
			flags,
			0,
		)
		if err != nil {
			return fmt.Errorf("open state tree entry %s: %w", path, err)
		}
		defer windows.CloseHandle(handle)

		var byHandle windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(handle, &byHandle); err != nil {
			return fmt.Errorf("inspect state tree handle %s: %w", path, err)
		}
		if byHandle.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("state tree contains a reparse point: %s", path)
		}
		if !info.IsDir() {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("state tree contains a non-regular file: %s", path)
			}
			if byHandle.NumberOfLinks != 1 {
				return fmt.Errorf("state tree file has multiple hard links: %s (links=%d)", path, byHandle.NumberOfLinks)
			}
		}
		return nil
	})
}
