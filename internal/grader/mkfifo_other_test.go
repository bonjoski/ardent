//go:build !unix

package grader

import "testing"

func mkfifoTest(t *testing.T, _ string) {
	t.Helper()
	t.Skip("mkfifo unsupported on this platform")
}
