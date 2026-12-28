//go:build !unix

package cmd

import (
	"os/exec"
	"strconv"
)

// killWithDescendants makes cancelling also stop what the child started, such
// as git and cdxgen.
func killWithDescendants(child *exec.Cmd) {
	child.Cancel = func() error {
		if err := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(child.Process.Pid)).Run(); err != nil {
			return child.Process.Kill()
		}
		return nil
	}
}
