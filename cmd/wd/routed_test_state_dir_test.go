package main

import (
	"testing"

	"wedecent.com/wedecent/internal/testutil"
)

func privateRoutedTestStateDir(t *testing.T) string {
	t.Helper()
	return testutil.PrivateStateDir(t)
}
