//go:build unix

package run

import (
	"os"
	"syscall"
)

var reloadSignal os.Signal = syscall.SIGHUP
