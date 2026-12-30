//go:build android || (!linux && !windows && (!darwin || ios))

package service

func (*config) prepareUplink() error { return nil }
