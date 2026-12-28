//go:build unix

package cmd

import (
	"os/exec"
	"syscall"
)

// killWithDescendants makes cancelling also stop what the child started, such
// as git and cdxgen.
func killWithDescendants(child *exec.Cmd) {
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	child.Cancel = func() error {
		return syscall.Kill(-child.Process.Pid, syscall.SIGKILL)
	}
}
