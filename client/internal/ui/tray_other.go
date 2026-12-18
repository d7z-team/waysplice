//go:build !linux || android

package ui

func trayAvailable() bool { return true }
