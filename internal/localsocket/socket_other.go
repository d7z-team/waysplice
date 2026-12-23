//go:build (!linux || android) && (!darwin || ios)

package localsocket

import (
	"errors"
	"net"
)

var errUnsupported = errors.New("local management requires Linux or macOS")

func CheckPath(string) error { return errUnsupported }

func CheckDir(string, bool) error { return errUnsupported }

func Listen(string) (net.Listener, error) { return nil, errUnsupported }
