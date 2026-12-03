// Command authority records an issuance and mounts its renewal and CRL service over HTTPS.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/issuer"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() (err error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	key, err := pki.GenerateKey("ed25519")
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	root, err := pki.CreateRoot(key, pki.CAProfile{Subject: pkix.Name{CommonName: "example-root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), MaxPathLen: 2})
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "waysplice-issuer-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	opts := issuer.Options{Authority: pki.Issuer{Chain: []*x509.Certificate{root}, Signer: key}}
	if err = issuer.Initialize(ctx, dir, opts, true, nil); err != nil {
		return err
	}
	store, err := issuer.Open(ctx, dir, opts)
	if err != nil {
		return err
	}
	defer store.Close()
	if _, err = store.CRL(ctx, false); err != nil {
		return err
	}
	nodeKey, err := pki.GenerateKey("ed25519")
	if err != nil {
		return err
	}
	csr, err := pki.CreateCSR(nodeKey, pkix.Name{})
	if err != nil {
		return err
	}
	if _, err = store.Issue(ctx, issuer.IssueRequest{CSR: csr, Approved: sha256.Sum256(csr.RawSubjectPublicKeyInfo), Role: "identity", Profile: pki.CAProfile{NotBefore: now, NotAfter: now.Add(time.Hour)}}); err != nil {
		return err
	}
	server := httptest.NewTLSServer(store.Handler())
	defer server.Close()
	maintained := make(chan error, 1)
	go func() { maintained <- store.Maintain(ctx) }()
	defer func() {
		cancel()
		server.Close()
		if workerErr := <-maintained; workerErr != nil && !errors.Is(workerErr, context.Canceled) {
			err = errors.Join(err, workerErr)
		}
	}()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/v1/crls/"+fmt.Sprintf("%x", sha256.Sum256(root.Raw)), nil)
	if err != nil {
		return err
	}
	response, err := server.Client().Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("CRL: HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, pki.MaxCRLBytes+1))
	if err != nil {
		return err
	}
	if _, err = pki.ParseFullCRL(data, root); err != nil {
		return err
	}
	records, err := store.Status(ctx)
	if err != nil {
		return err
	}
	shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	cancel()
	if err = server.Config.Shutdown(shutdown); err != nil {
		return err
	}
	fmt.Printf("Recorded %d operations; verified the HTTPS CRL and stopped maintenance\n", len(records))
	return nil
}
