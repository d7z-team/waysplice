// Command vpn creates a short-lived client package and prints its root fingerprint.
package main

import (
	"archive/zip"
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/service"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() (result error) {
	forward := flag.Bool("forward", false, "create a user-space forwarding profile")
	flag.Parse()
	host := demo.NewHost(2)
	host.Groups = []string{"Dev"}
	opts, err := demo.NodeOptions(host)
	if err != nil {
		return err
	}
	files, err := demo.CredentialFiles(opts[0].Auth)
	if err != nil {
		return err
	}
	files["node.yml"] = []byte("interface: {mode: tun}\n")
	if *forward {
		files["node.yml"] = []byte(`interface: {mode: netstack}
forwards:
  - direction: host_to_mesh
    protocol: tcp
    listen: "127.0.0.1:0"
    target: "10.13.0.6:80"
`)
	}
	p := service.Profile{
		Config: files["node.yml"], Root: files["pki/root.pem"], Key: files["pki/node.key"],
		Node: files["pki/node.pem"], Grant: files["pki/grant.pem"],
	}
	info, err := service.InspectProfile(context.Background(), &p)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", "demo-*.waysplice")
	if err != nil {
		return err
	}
	defer func() {
		if result != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()
	archive := zip.NewWriter(f)
	for name, data := range files {
		entry, e := archive.Create(name)
		if e != nil {
			return e
		}
		if _, e = entry.Write(data); e != nil {
			return e
		}
	}
	if err = archive.Close(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	fmt.Printf("%s\n%s  %s  %s  SHA-256 %s\n", f.Name(), info.Mode, info.Member.Network, info.Member.IPv4, info.Root)
	return nil
}
