package pki

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/issuer"
	"gopkg.d7z.net/waysplice/pki/issuerhttp"
)

func runIssuer(ctx context.Context, args []string, out, diagnostics io.Writer) error {
	op := args[0]
	f := flag.NewFlagSet("waysplice pki "+op, flag.ContinueOnError)
	f.SetOutput(diagnostics)
	setUsage(f, op)
	var caFile, keyFile, passwordFile, stateDir, inventoryFile, listen, certFile, serialText, tlsCert, tlsKey, nextCA string
	var first, refresh, successors bool
	var peer pki.PeerID
	var peerSet bool
	var reason int
	var dst string
	f.StringVar(&caFile, "ca", "", "complete CA PEM chain, issuer first and trusted root last")
	if op != "status" && op != "inventory" {
		f.StringVar(&keyFile, "key", "", "CA PKCS#8 private key")
		f.StringVar(&passwordFile, "password-file", "", "non-empty CA key password file")
	}
	f.StringVar(&stateDir, "state", "", "CA state directory (default: .waysplice/issuers/signing-identity)")
	switch op {
	case "init":
		f.BoolVar(&first, "first", false, "explicitly declare this CA's first issuance")
		f.StringVar(&inventoryFile, "inventory", "", "complete JSON inventory with CRL baseline")
	case "serve":
		f.StringVar(&listen, "listen", "127.0.0.1:8081", "numeric IP:port (default loopback; mesh mapping or HTTPS)")
		f.StringVar(&tlsCert, "tls-cert", "", "HTTPS certificate chain")
		f.StringVar(&tlsKey, "tls-key", "", "HTTPS private key")
	case "unblock":
		f.TextVar(&peer, "peer", pki.PeerID{}, "public key to permit for future issuance")
	case "rebind":
		f.StringVar(&nextCA, "new-ca", "", "replacement chain with the same signing identity")
	case "inventory":
		f.StringVar(&dst, "out", "-", "complete inventory JSON")
	case "revoke":
		f.StringVar(&certFile, "cert", "", "direct certificate to revoke")
		f.StringVar(&serialText, "serial", "", "direct serial number in decimal")
		f.IntVar(&reason, "reason", 0, "RFC 5280 CRL reason code")
		f.BoolVar(&successors, "successors", false, "also revoke automatic successors")
		f.Func("peer", "revoke and block every registered certificate of this public key", func(value string) error { peerSet = true; return peer.UnmarshalText([]byte(value)) })
		f.StringVar(&dst, "out", "-", "DER CRL output")
	case "crl":
		f.BoolVar(&refresh, "refresh", false, "publish a fresh signed CRL")
		f.StringVar(&dst, "out", "-", "DER CRL output")
	}
	if err := f.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	chain, err := readChain(caFile)
	if err != nil {
		return err
	}
	if stateDir == "" {
		stateDir = defaultState(chain[0])
	}
	if op == "status" {
		receipts, err := issuer.ReadStatus(ctx, stateDir, chain)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(receipts)
	}
	var key crypto.Signer
	if op != "inventory" {
		key, err = readKey(keyFile, passwordFile)
	}
	if err != nil {
		return err
	}
	opts := issuer.Options{Authority: pki.Issuer{Chain: chain, Signer: key}}
	if op == "init" {
		if first == (inventoryFile != "") {
			return errors.New("choose --first or a complete --inventory")
		}
		var inventory issuer.Inventory
		if inventoryFile != "" {
			data, e := os.ReadFile(inventoryFile)
			if e != nil {
				return e
			}
			if e = json.Unmarshal(data, &inventory); e != nil {
				return e
			}
			if len(inventory.CRL) == 0 {
				return errors.New("inventory requires a complete CRL baseline")
			}
		}
		if err = issuer.Initialize(ctx, stateDir, opts, inventory); err != nil {
			return err
		}
	}
	store, err := issuer.Open(ctx, stateDir, opts)
	if err != nil {
		return err
	}
	switch op {
	case "inventory":
		inventory, e := store.Export(ctx)
		if e != nil {
			return e
		}
		data, e := json.Marshal(inventory)
		if e != nil {
			return e
		}
		return save(dst, data, out)
	case "unblock":
		if peer == (pki.PeerID{}) {
			return errors.New("--peer required")
		}
		return store.Unblock(ctx, peer)
	case "rebind":
		next, e := readChain(nextCA)
		if e != nil {
			return e
		}
		return store.Rebind(ctx, next)
	case "init":
		_, err = store.CRL(ctx, false)
		return err
	case "crl":
		data, err := store.CRL(ctx, refresh)
		if err != nil {
			return err
		}
		return save(dst, data, out)
	case "revoke":
		count := 0
		for _, chosen := range []bool{certFile != "", serialText != "", peerSet} {
			if chosen {
				count++
			}
		}
		if count != 1 {
			return errors.New("choose exactly one of --cert, --serial or --peer")
		}
		var serial *big.Int
		if certFile != "" {
			certs, e := readChain(certFile)
			if e != nil {
				return e
			}
			if e = certs[0].CheckSignatureFrom(chain[0]); e != nil || !bytes.Equal(certs[0].RawIssuer, chain[0].RawSubject) {
				return errors.New("certificate is not directly issued by this CA")
			}
			serial = certs[0].SerialNumber
		} else if serialText != "" {
			var ok bool
			serial, ok = new(big.Int).SetString(serialText, 10)
			if !ok {
				return errors.New("invalid decimal serial")
			}
		}
		selection := issuer.Revocation{Serial: serial, Reason: reason, Successors: successors}
		if peerSet {
			selection.Peer = &peer
		}
		data, err := store.Revoke(ctx, selection)
		if err != nil {
			return err
		}
		return save(dst, data, out)
	case "serve":
		address, err := netip.ParseAddrPort(listen)
		if err != nil || !address.IsValid() {
			return errors.New("certificate listener requires a numeric IP:port")
		}
		if (tlsCert == "") != (tlsKey == "") {
			return errors.New("--tls-cert and --tls-key are required together")
		}
		if _, err = store.CRL(ctx, false); err != nil {
			return err
		}
		listener, err := net.Listen("tcp", listen)
		if err != nil {
			return err
		}
		defer listener.Close()
		server := &http.Server{Handler: issuerhttp.Handler(store), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		done := make(chan error, 2)
		go func() {
			if tlsCert != "" {
				done <- server.ServeTLS(listener, tlsCert, tlsKey)
			} else {
				done <- server.Serve(listener)
			}
		}()
		go func() { done <- store.Maintain(ctx) }()
		scheme := "http"
		if tlsCert != "" {
			scheme = "https"
		}
		if _, err = fmt.Fprintf(diagnostics, "waysplice certificate service: %s://%s\n", scheme, listener.Addr()); err != nil {
			cancel()
		}
		remaining := 2
		select {
		case <-ctx.Done():
			if err == nil {
				err = ctx.Err()
			}
		case err = <-done:
			remaining--
		}
		cancel()
		shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if e := server.Shutdown(shutdown); e != nil {
			_ = server.Close()
			err = errors.Join(err, e)
		}
		// Both workers must stop before their shared state is released.
		for i := 0; i < remaining; i++ {
			if workerErr := <-done; workerErr != nil && !errors.Is(workerErr, context.Canceled) && !errors.Is(workerErr, http.ErrServerClosed) {
				err = errors.Join(err, workerErr)
			}
		}
		return err
	default:
		return errors.New("unknown issuer operation")
	}
}
