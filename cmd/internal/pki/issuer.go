package pki

import (
	"bytes"
	"context"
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
)

func runIssuer(ctx context.Context, args []string, out, diagnostics io.Writer) error {
	op := args[0]
	f := flag.NewFlagSet("waysplice pki "+op, flag.ContinueOnError)
	f.SetOutput(diagnostics)
	setUsage(f, op)
	var caFile, keyFile, passwordFile, stateDir, baseline, listen, certFile, serialText string
	var first, refresh bool
	var delay time.Duration
	var reason int
	var dst string
	f.StringVar(&caFile, "ca", "", "complete CA PEM chain, issuer first and trusted root last")
	if op != "status" {
		f.StringVar(&keyFile, "key", "", "CA PKCS#8 private key")
		f.StringVar(&passwordFile, "password-file", "", "non-empty CA key password file")
	}
	f.StringVar(&stateDir, "state", "", "CA state directory (default: .waysplice/issuers/CA-fingerprint)")
	switch op {
	case "init":
		f.BoolVar(&first, "first", false, "explicitly declare this CA's first issuance")
		f.StringVar(&baseline, "crl", "", "existing full CRL baseline, PEM or DER")
	case "serve":
		f.StringVar(&listen, "listen", "127.0.0.1:8081", "numeric loopback IP:port (mesh mapping or HTTPS reverse proxy target)")
		f.DurationVar(&delay, "retire-delay", time.Hour, "delay between installation confirmation and predecessor withdrawal")
	case "revoke":
		f.StringVar(&certFile, "cert", "", "direct certificate to revoke")
		f.StringVar(&serialText, "serial", "", "direct serial number in decimal")
		f.IntVar(&reason, "reason", 0, "RFC 5280 CRL reason code")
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
	key, err := readKey(keyFile, passwordFile)
	if err != nil {
		return err
	}
	opts := issuer.Options{Authority: pki.Issuer{Chain: chain, Signer: key}, RetireDelay: delay}
	if op == "init" {
		var data []byte
		if baseline != "" {
			data, err = os.ReadFile(baseline)
			if err != nil {
				return err
			}
		}
		if err = issuer.Initialize(ctx, stateDir, opts, first, data); err != nil {
			return err
		}
	}
	store, err := issuer.Open(ctx, stateDir, opts)
	if err != nil {
		return err
	}
	defer store.Close()
	switch op {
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
		if (certFile == "") == (serialText == "") {
			return errors.New("choose exactly one of -cert or -serial")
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
		} else {
			var ok bool
			serial, ok = new(big.Int).SetString(serialText, 10)
			if !ok {
				return errors.New("invalid decimal serial")
			}
		}
		data, err := store.Revoke(ctx, serial, reason)
		if err != nil {
			return err
		}
		return save(dst, data, out)
	case "serve":
		address, err := netip.ParseAddrPort(listen)
		if err != nil || !address.Addr().IsLoopback() {
			return errors.New("certificate listener requires a numeric loopback IP:port; expose it through mesh forwarding or an HTTPS proxy")
		}
		if delay <= 0 {
			return errors.New("retire-delay must be positive")
		}
		if _, err = store.CRL(ctx, false); err != nil {
			return err
		}
		listener, err := net.Listen("tcp", listen)
		if err != nil {
			return err
		}
		server := &http.Server{Handler: store.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		done := make(chan error, 2)
		go func() { done <- server.Serve(listener) }()
		go func() { done <- store.Maintain(ctx) }()
		if _, err = fmt.Fprintf(diagnostics, "waysplice certificate service: http://%s\n", listener.Addr()); err != nil {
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
		// Wait for both workers before closing their shared state and HTTP client.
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
