//go:build windows || linux || (darwin && !ios)

// Command waysplice-client runs the desktop and Android network client.
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	"gopkg.d7z.net/waysplice/client/internal/ui"
	"gopkg.d7z.net/waysplice/logos"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
)

func main() {
	var dir string
	if runtime.GOOS != "android" {
		flag.Func("data-dir", "directory for networks and certificate authorities", func(value string) error {
			if strings.TrimSpace(value) == "" {
				return fmt.Errorf("empty directory")
			}
			dir = value
			return nil
		})
		flag.Parse()
		if flag.NArg() != 0 {
			flag.Usage()
			os.Exit(2)
		}
	}
	a := app.NewWithID("net.d7z.waysplice")
	a.SetIcon(fyne.NewStaticResource("waysplice.svg", logos.SVG))
	ui.New(a, dir).ShowAndRun()
}
