//go:build !linux

package service

import "syscall"

func (*config) socketControl(string, string, syscall.RawConn) error { return syscall.ENOTSUP }
