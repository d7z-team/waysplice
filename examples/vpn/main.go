// Command vpn creates a short-lived client configuration and prints its root fingerprint.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() (result error) {
	forward := flag.Bool("forward", false, "create a user-space forwarding profile")
	passwordFile := flag.String("password-file", "", "encrypt the node key with a password from this file")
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
	config := []byte("interface: {mode: vpn}\ntransport: {listen: {automatic: true}}\n")
	if *forward {
		config = []byte(`interface: {mode: netstack}
transport: {listen: {automatic: true}}
forwards:
  - direction: host_to_mesh
    protocol: tcp
    listen: "127.0.0.1:0"
    target: "10.13.0.6:80"
`)
	}
	p := service.Profile{
		Overrides: service.NodeOverrides{Timing: &service.Timing{DialTimeout: 5 * time.Second}},
		Config:    config, Root: files["pki/root.pem"], Key: files["pki/node.key"],
		Node: files["pki/node.pem"], Grant: files["pki/grant.pem"],
	}
	info, err := service.InspectProfile(context.Background(), &p)
	if err != nil {
		return err
	}
	if *passwordFile != "" {
		raw, err := os.ReadFile(*passwordFile)
		if err != nil {
			return err
		}
		defer clear(raw)
		password := bytes.TrimRight(raw, "\r\n")
		if len(password) == 0 {
			return fmt.Errorf("empty password file")
		}
		key, err := pki.ParseKeyPEM(p.Key, "")
		if err != nil {
			return err
		}
		p.Key, err = pki.EncodeKeyPEM(key, string(password))
		if err != nil {
			return err
		}
		if err = service.Check(context.Background(), "", service.Options{
			Profile:     func() *service.Profile { return &p },
			KeyPassword: func() (string, error) { return string(password), nil },
		}); err != nil {
			return err
		}
	}
	data, err := p.ExportYAML()
	if err != nil {
		return err
	}
	defer clear(data)
	f, err := os.CreateTemp("", "demo-*.yml")
	if err != nil {
		return err
	}
	defer func() {
		if result != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	fmt.Printf("%s\n%s  %s  %s  SHA-256 %s\n", f.Name(), info.Mode, info.Member.Network, info.Member.IPv4, info.Root)
	return nil
}
