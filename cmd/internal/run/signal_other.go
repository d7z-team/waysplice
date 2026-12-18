//go:build !unix

package run

import "os"

var reloadSignal os.Signal
