//go:build !linux || android

package service

import "context"

func watchUplink(context.Context) <-chan struct{} { return nil }
