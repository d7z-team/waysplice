package issuer

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/pki"
)

type PendingCA struct {
	CSR *x509.CertificateRequest
	Key []byte
}

func (p PendingCA) Directory() string {
	return RequestDirectory(p.CSR.RawSubjectPublicKeyInfo)
}

func RequestDirectory(spki []byte) string {
	return fmt.Sprintf("request-%x", sha256.Sum256(spki))
}

func (p PendingCA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: p.CSR.Raw})
}

func (p PendingCA) unlock(password string) error {
	key, err := pki.ParseKeyPEM(p.Key, password)
	if err != nil {
		return i18n.Problem{Code: "ca.unlock", Value: p.CSR.Subject.CommonName}
	}
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil || !bytes.Equal(public, p.CSR.RawSubjectPublicKeyInfo) {
		return i18n.Problem{Code: "error.keyMismatch"}
	}
	return nil
}

func (v *Vault) RequestCA(r CARequest) (PendingCA, error) {
	if !workspace.ValidDisplayName(r.Name) {
		return PendingCA{}, i18n.Problem{Code: "error.name"}
	}
	key, encrypted, err := r.generateKey()
	if err != nil {
		return PendingCA{}, err
	}
	csr, err := pki.CreateCSR(key, pkix.Name{CommonName: r.Name})
	if err != nil {
		return PendingCA{}, err
	}
	pending := PendingCA{CSR: csr, Key: encrypted}
	if v.Pending == nil {
		v.Pending = make(map[string]PendingCA)
	}
	v.Pending[pending.Directory()] = pending
	return pending, nil
}

func (v *Vault) CompleteCA(directory string, a Authority, password string) error {
	pending, ok := v.Pending[directory]
	if !ok {
		return i18n.Problem{Code: "workspace.changed"}
	}
	if len(a.Chain) < 2 || !bytes.Equal(pending.CSR.RawSubjectPublicKeyInfo, a.Chain[0].RawSubjectPublicKeyInfo) {
		return i18n.Problem{Code: "error.keyMismatch"}
	}
	if err := pending.unlock(password); err != nil {
		return err
	}
	a.Key = pending.Key
	if err := v.Import(a); err != nil {
		return err
	}
	delete(v.Pending, directory)
	return nil
}
