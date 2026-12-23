//go:build (linux && !android) || windows || (darwin && !ios)

// Command waysplice-vpn hosts the node for one authenticated desktop session.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/platform"
)

func main() {
	if len(os.Args) != 3 {
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	conn, err := platform.DialUI(ctx, os.Args[1], os.Args[2])
	cancel()
	if err != nil {
		os.Exit(1)
	}
	lifetime, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err = platform.ServeVPN(lifetime, conn)
	stop()
	if err != nil {
		os.Exit(1)
	}
}
