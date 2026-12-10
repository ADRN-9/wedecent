//go:build !windows

package trust

import (
	"fmt"
	"os"
	"path/filepath"
)

func replaceStoreFile(source, destination string) error {
	if err := os.Rename(source, destination); err != nil {
		return err
	}

	directories := []string{filepath.Dir(destination)}
	sourceDir := filepath.Dir(source)
	if filepath.Clean(sourceDir) != filepath.Clean(directories[0]) {
		directories = append(directories, sourceDir)
	}
	for _, path := range directories {
		dir, err := os.Open(path)
		if err != nil {
			return &storePublicationError{
				state: storePublished,
				err:   fmt.Errorf("trust store was published but parent directory %s could not be opened for sync: %w", path, err),
			}
		}
		syncErr := dir.Sync()
		closeErr := dir.Close()
		if syncErr != nil {
			return &storePublicationError{
				state: storePublished,
				err:   fmt.Errorf("trust store was published but parent directory %s could not be synchronized: %w", path, syncErr),
			}
		}
		if closeErr != nil {
			return &storePublicationError{
				state: storePublished,
				err:   fmt.Errorf("trust store was published but parent directory %s close failed: %w", path, closeErr),
			}
		}
	}
	return nil
}
