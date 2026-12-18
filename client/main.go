//go:build windows || linux

// Command waysplice-client runs the desktop and Android network client.
package main

import (
	"gopkg.d7z.net/waysplice/client/internal/ui"
	"gopkg.d7z.net/waysplice/logos"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
)

func main() {
	a := app.NewWithID("net.d7z.waysplice")
	a.SetIcon(fyne.NewStaticResource("waysplice.svg", logos.SVG))
	ui.New(a).ShowAndRun()
}
