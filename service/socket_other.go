//go:build !linux && !windows

package service

func (*config) prepareUplink() error { return nil }
